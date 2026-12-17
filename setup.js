'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const backup = true;
  const role = backup ? 'backup' : 'primary';
  const STORE = 'keycheck-key-enrollment-v1-' + role;
  const encoder = new TextEncoder();
  const probeText = encoder.encode('Key test: encryption capability check, version 1.');
  const expectedOrigin = 'https://foxiom-ana.github.io';
  let enrollment = null;
  let busy = false;
  const random = n => crypto.getRandomValues(new Uint8Array(n));
  const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
  const decode = value => Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')), c => c.charCodeAt(0));
  const equal = (a,b) => a.length === b.length && a.every((v,i) => v === b[i]);

  function status(message, error = false) { $('status').textContent = message; $('status').dataset.error = String(error); }
  function setBusy(value) {
    busy = value;
    $('register').disabled = value || Boolean(enrollment);
    $('verify').disabled = value || !enrollment;
    $('save').disabled = value || !enrollment;
    $('import').disabled = value;
  }
  function render() {
    $('result').hidden = !enrollment;
    if (enrollment) {
      $('registrationState').textContent = enrollment.verifiedAt ? 'Registered and checked' : 'Registered; the second check is still needed';
      $('encryptionState').textContent = enrollment.prfVerifiedAt ? 'Direct encryption worked on the checked device. ' : enrollment.probe ? 'Test message prepared; check the key to confirm it opens.' : 'Direct encryption has not been confirmed. The credential can still be used for website authentication.';
      $('metadata').textContent = JSON.stringify(enrollment, null, 2);
    }
    setBusy(busy);
  }
  function persist() {
    try { localStorage.setItem(STORE, JSON.stringify(enrollment)); }
    catch { status('The key is registered, but this browser could not save the setup. Save the setup file before closing this page.'); }
    render();
  }
  function validateRecord(value) {
    if (!value || value.role !== role || value.version !== 1 || value.origin !== expectedOrigin || value.rpId !== location.hostname || typeof value.credentialId !== 'string' || value.credentialId.length > 6000 || typeof value.publicKey !== 'string' || value.publicKey.length > 3000 || ![-7,-257].includes(value.algorithm) || typeof value.salt !== 'string' || decode(value.salt).length !== 32 || !decode(value.publicKey).length || !decode(value.credentialId).length) throw new Error('This is not a valid setup file for this website.');
    if(value.probe && (decode(value.probe.iv).length !== 12 || typeof value.probe.ciphertext !== 'string' || value.probe.ciphertext.length > 1000)) throw new Error('The encrypted test message is not valid.');
    return value;
  }
  async function clientData(response, challenge, type) {
    const client = JSON.parse(new TextDecoder().decode(response.clientDataJSON));
    if (client.type !== type || client.origin !== expectedOrigin || client.crossOrigin === true || client.challenge !== encode(challenge)) throw new Error('The browser response did not match this registration request.');
  }
  async function checkAuthData(value) {
    const data = new Uint8Array(value);
    const rpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(location.hostname)));
    if(data.length < 37 || !equal(data.slice(0,32),rpHash) || (data[32] & 5) !== 5) throw new Error('The key did not confirm both its presence and PIN verification for this website.');
  }
  function rawEcdsa(value) {
    const sig = new Uint8Array(value);
    if(sig[0] !== 0x30 || sig[1] !== sig.length - 2 || sig[2] !== 2) throw new Error('Unexpected signature format.');
    const rLength = sig[3], sStart = 4 + rLength;
    if(sig[sStart] !== 2 || sStart + 2 + sig[sStart+1] !== sig.length) throw new Error('Unexpected signature format.');
    const part = bytes => {
      if(bytes.length === 33 && bytes[0] === 0) bytes = bytes.slice(1);
      if(!bytes.length || bytes.length > 32) throw new Error('Unexpected signature size.');
      const out = new Uint8Array(32); out.set(bytes,32-bytes.length); return out;
    };
    const out = new Uint8Array(64); out.set(part(sig.slice(4,sStart))); out.set(part(sig.slice(sStart+2)),32); return out;
  }
  async function verifySignature(credential) {
    const response = credential.response;
    await checkAuthData(response.authenticatorData);
    const auth = new Uint8Array(response.authenticatorData);
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', response.clientDataJSON));
    const signed = new Uint8Array(auth.length + hash.length); signed.set(auth); signed.set(hash,auth.length);
    const es = enrollment.algorithm === -7;
    const publicKey = await crypto.subtle.importKey('spki', decode(enrollment.publicKey), es ? {name:'ECDSA',namedCurve:'P-256'} : {name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'}, false, ['verify']);
    const valid = await crypto.subtle.verify(es ? {name:'ECDSA',hash:'SHA-256'} : {name:'RSASSA-PKCS1-v1_5'}, publicKey, es ? rawEcdsa(response.signature) : response.signature, signed);
    if(!valid) throw new Error('The key’s signature could not be verified.');
  }
  async function encryptionKey(prf) {
    const material = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:decode(enrollment.salt),info:encoder.encode('keycheck/enrollment-probe/v1')}, material, {name:'AES-GCM',length:256}, false, ['encrypt','decrypt']);
  }
  async function makeProbe(prf) {
    const iv = random(12);
    const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode(expectedOrigin)}, await encryptionKey(prf), probeText);
    enrollment.probe = {iv:encode(iv),ciphertext:encode(ciphertext)};
  }
  function explain(error) {
    if(error.name === 'NotAllowedError') return 'The key request was canceled or timed out. Keep the key connected, then try again. Use the key’s PIN in the browser prompt.';
    if(error.name === 'InvalidStateError') return 'This key already has the requested credential. Use the existing setup file and check it instead.';
    if(error.name === 'NotSupportedError') return 'This browser or key does not support the requested operation. Try Chrome with the key connected by USB-C.';
    if(error.name === 'SecurityError') return 'Open the setup page directly at its HTTPS address in a full browser tab.';
    return error.message || 'The key check did not complete. No reset was performed.';
  }
  $('register').addEventListener('click', async () => {
    if(busy || enrollment) return;
    setBusy(true); status('Follow the browser’s security-key prompt, then touch the YubiKey’s gold contact.');
    try {
      const challenge = random(32), salt = random(32);
      const credential = await navigator.credentials.create({publicKey:{
        challenge,rp:{id:location.hostname,name:'Security key test'},
        user:{id:random(32),name:backup?'backup':'primary',displayName:backup?'Backup key':'Primary key'},
        pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
        authenticatorSelection:{authenticatorAttachment:'cross-platform',residentKey:'preferred',userVerification:'required'},
        attestation:'none',timeout:120000,hints:['security-key'],extensions:{prf:{eval:{first:salt}}}
      }});
      if(!credential) throw new Error('The browser did not return a key credential.');
      await clientData(credential.response,challenge,'webauthn.create');
      await checkAuthData(credential.response.getAuthenticatorData());
      const publicKey = credential.response.getPublicKey();
      const algorithm = credential.response.getPublicKeyAlgorithm();
      if(!publicKey || ![-7,-257].includes(algorithm)) throw new Error('This browser could not export the public registration details. The key may now contain a credential; do not reset it.');
      if (credential.authenticatorAttachment === 'platform') throw new Error('Choose your physical security key instead of a phone passkey.');
      enrollment = {role,version:1,origin:expectedOrigin,rpId:location.hostname,credentialId:encode(credential.rawId),publicKey:encode(publicKey),algorithm,transports:['usb','nfc'],salt:encode(salt),createdAt:new Date().toISOString(),verifiedAt:null,prfVerifiedAt:null,probe:null};
      persist();
      const prf = credential.getClientExtensionResults()?.prf?.results?.first;
      if(prf) { await makeProbe(prf); persist(); }
      status('Your browser saved the key registration locally. Now choose “Check the registered key” to confirm it works.');
    } catch(error) { status(explain(error),true); }
    finally { setBusy(false); render(); }
  });
  $('verify').addEventListener('click', async () => {
    if(busy || !enrollment) return;
    setBusy(true);status('Use the same key and follow the browser prompt. This checks the saved registration.');
    try {
      const challenge = random(32);
      const credential = await navigator.credentials.get({publicKey:{challenge,rpId:enrollment.rpId,allowCredentials:[{type:'public-key',id:decode(enrollment.credentialId),transports:['usb','nfc']}],userVerification:'required',timeout:120000,hints:['security-key'],extensions:{prf:{eval:{first:decode(enrollment.salt)}}}}});
      if(!credential || encode(credential.rawId) !== enrollment.credentialId) throw new Error('The browser returned a different key registration.');
      await clientData(credential.response,challenge,'webauthn.get'); await verifySignature(credential);
      enrollment.verifiedAt = new Date().toISOString();
      enrollment.prfVerifiedAt = null;
      const prf = credential.getClientExtensionResults()?.prf?.results?.first;
      if(prf && enrollment.probe) {
        const clear = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(enrollment.probe.iv),additionalData:encoder.encode(expectedOrigin)}, await encryptionKey(prf), decode(enrollment.probe.ciphertext)));
        if(!equal(clear,probeText)) throw new Error('The encryption check did not match.');
        enrollment.prfVerifiedAt = new Date().toISOString();
        status('Success: this key authenticated and opened the encrypted test message. Save the setup file. Only a sample message was used.');
      } else if(prf) {
        await makeProbe(prf);
        status('The key authenticated and prepared an encrypted test message. Check the key once more to confirm it can open that message.');
      } else {
        enrollment.prfVerifiedAt = null;
        status('The key authenticated successfully. This device did not provide direct-encryption support; a server may be needed for authentication. Save the setup file.');
      }
      persist();
    } catch(error) { status(explain(error),true); }
    finally { setBusy(false);render(); }
  });
  $('save').addEventListener('click', () => {
    if(!enrollment || busy) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(enrollment,null,2)+'\n'],{type:'application/json'}));
    const link = document.createElement('a'); link.href=url;link.download='keycheck-'+role+'-setup.json';document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);
  });
  $('import').addEventListener('change', async event => {
    const file = event.target.files?.[0]; if(!file || busy) return;
    try {
      if(file.size > 20000) throw new Error('This setup file is too large.');
      const record = validateRecord(JSON.parse(await file.text()));
      if(enrollment && enrollment.credentialId !== record.credentialId) throw new Error('This browser already has a different saved registration. Keep its setup file and use a separate browser profile for another key.');
      enrollment = {...record,verifiedAt:null,prfVerifiedAt:null};persist();status('Setup file loaded. Connect that key and choose “Check the registered key.”');
    } catch(error) { status(explain(error),true); }
    event.target.value='';
  });
  $('origin').textContent=location.origin;
  if(location.origin !== expectedOrigin || !window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential || !crypto.subtle) {
    $('register').disabled=true;$('import').disabled=true;status('Open this page directly at '+expectedOrigin+' in current Chrome or Safari to register the key.',true);return;
  }
  try { const saved=localStorage.getItem(STORE);if(saved) enrollment=validateRecord(JSON.parse(saved)); }
  catch { status('The browser’s previous setup could not be loaded. Import the saved setup file before creating another credential.',true);$('register').disabled=true;return; }
  render();status(enrollment ? 'This browser has a saved registration. Connect the key and check it.' : 'Ready when you are. Connect the YubiKey and tap the registration button.');
})();
