import React, { useState, useMemo, useEffect } from 'react';
import CryptoJS from 'crypto-js';
import { User } from './types';

const USERS: User[] = [
  { id: '1', name: 'Saputra', salt: '203022510001' },
  { id: '2', name: 'Alice', salt: '203022510002' },
  { id: '3', name: 'Bob', salt: '203022510003' },
  { id: '4', name: 'Charlie', salt: '203022510004' },
  { id: '5', name: 'Diana', salt: '203022510005' },
  { id: '6', name: 'Frank', salt: '203022510006' },
  { id: '7', name: 'Grace', salt: '203022510008' },
  { id: '8', name: 'Heidi', salt: '203022510009' },
  { id: '9', name: 'Judy', salt: '203022510010' },
  { id: '10', name: 'Mallory', salt: '203022510011' },
];

// Define a static, zeroed IV for deterministic encryption
const STATIC_IV = CryptoJS.enc.Hex.parse('00000000000000000000000000000000');


const TelkomUniversityLogo: React.FC = () => (
    <div className="flex flex-col items-center sm:items-end">
        <img 
            src="https://upload.wikimedia.org/wikipedia/commons/thumb/0/03/Logo_Telkom_University_potrait.png/960px-Logo_Telkom_University_potrait.png"
            alt="Telkom University Logo"
            className="h-20"
        />
    </div>
);


interface LabeledDisplayProps {
  label: string;
  value: string;
  placeholder: string;
  rows?: number;
}

const LabeledDisplay: React.FC<LabeledDisplayProps> = ({ label, value, placeholder, rows = 2 }) => (
    <div className="w-full">
        <label className="block text-sm font-medium text-gray-600">{label}</label>
        <textarea
            readOnly
            value={value}
            placeholder={placeholder}
            rows={rows}
            className="mt-1 block w-full px-3 py-2 bg-gray-100 border border-gray-300 rounded-md shadow-sm focus:outline-none sm:text-sm text-gray-700 resize-none"
        />
    </div>
);

const App: React.FC = () => {
    // --- Configuration State ---
    const [selectedUserId, setSelectedUserId] = useState<string>('');
    const [hashAlgorithm] = useState<'SHA-1'>('SHA-1');
    const [encryptionAlgorithm] = useState<'AES-128'>('AES-128');
    const [encryptionKey, setEncryptionKey] = useState<string>('');
    const [error, setError] = useState<string>('');

    // --- Encryption State ---
    const [message, setMessage] = useState<string>('');
    const [hashedMessage, setHashedMessage] = useState<string>('');
    const [encryptedMessage, setEncryptedMessage] = useState<string>('');
    
    // --- Decryption State ---
    const [encryptedMessageForDecrypt, setEncryptedMessageForDecrypt] = useState<string>('');
    const [decryptedWithHash, setDecryptedWithHash] = useState<string>('');
    const [decryptedMessage, setDecryptedMessage] = useState<string>('');
    const [decryptedHash, setDecryptedHash] = useState<string>('');
    const [reHashedMessage, setReHashedMessage] = useState<string>('');

    // --- Verification State ---
    const [verificationStatus, setVerificationStatus] = useState<'PENDING' | 'VERIFIED' | 'UNVERIFIED'>('PENDING');

    // --- Derived Values ---
    const selectedUser = useMemo(() => USERS.find(u => u.id === selectedUserId), [selectedUserId]);
    
    const messageHex = useMemo(() => {
        if (!message) return '';
        return CryptoJS.enc.Utf8.parse(message).toString(CryptoJS.enc.Hex);
    }, [message]);
    
    const messageWithSalt = useMemo(() => {
        if (!message || !selectedUser) return '';
        return message + selectedUser.salt;
    }, [message, selectedUser]);
    
    const messageWithHash = useMemo(() => {
        if (!messageHex || !hashedMessage) return '';
        return messageHex + hashedMessage;
    }, [messageHex, hashedMessage]);

    const decryptedMessageWithSalt = useMemo(() => {
        if (!decryptedMessage || !selectedUser) return '';
        return decryptedMessage + selectedUser.salt;
    }, [decryptedMessage, selectedUser]);
    
    // --- Effects ---
    useEffect(() => {
        if (decryptedHash && reHashedMessage) {
            if (decryptedHash === reHashedMessage) {
                setVerificationStatus('VERIFIED');
            } else {
                setVerificationStatus('UNVERIFIED');
            }
        } else { 
            setVerificationStatus('PENDING');
        }
    }, [decryptedHash, reHashedMessage]);

    // --- Helper Functions ---
    const resetCryptoState = () => {
        setHashedMessage('');
        setEncryptedMessage('');
        setEncryptedMessageForDecrypt('');
        setDecryptedWithHash('');
        setDecryptedMessage('');
        setDecryptedHash('');
        setReHashedMessage('');
        setVerificationStatus('PENDING');
        setEncryptionKey('');
        setError('');
    };
    
    // --- Event Handlers ---
    const handleHash = () => {
        if (!selectedUserId) {
            setError('Please select a user.');
            return;
        }
        if (!message) {
            setError('Please enter your message..');
            return;
        }
        setError('');
        const hash = CryptoJS.SHA1(messageWithSalt).toString(CryptoJS.enc.Hex);
        setHashedMessage(hash);
    };

    const handleEncrypt = () => {
        if (!hashedMessage) {
            setError('Please hash the message first.');
            return;
        }
        if (!encryptionKey) {
            setError("Please input secret key..");
            return;
        }
        const keySizeInChars = 16; // AES-128
        if (encryptionKey.length !== keySizeInChars) {
            setError(`Please input a 128 bit (${keySizeInChars} character) secret key`);
            return;
        }
        setError('');

        const key = CryptoJS.enc.Utf8.parse(encryptionKey);
        const plaintext = CryptoJS.enc.Hex.parse(messageWithHash);

        const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
            iv: STATIC_IV,
            mode: CryptoJS.mode.CBC,
            padding: CryptoJS.pad.Pkcs7
        });
        
        const ciphertextHex = encrypted.ciphertext.toString(CryptoJS.enc.Hex);
        
        setEncryptedMessage(ciphertextHex);
        setEncryptedMessageForDecrypt(ciphertextHex);
    };

    const handleDecrypt = () => {
        if (!encryptedMessageForDecrypt) {
            setError('Please provide an encrypted message.');
            return;
        }
        if (!encryptionKey) {
            setError("Please input secret key..");
            return;
        }
        const keySizeInChars = 16; // AES-128
        if (encryptionKey.length !== keySizeInChars) {
            setError(`Please input a 128 bit (${keySizeInChars} character) secret key`);
            return;
        }
        setError('');

        try {
            const key = CryptoJS.enc.Utf8.parse(encryptionKey);
            const ciphertext = CryptoJS.enc.Hex.parse(encryptedMessageForDecrypt);

            const decrypted = CryptoJS.AES.decrypt({ ciphertext: ciphertext } as any, key, {
                iv: STATIC_IV,
                mode: CryptoJS.mode.CBC,
                padding: CryptoJS.pad.Pkcs7
            });

            const decryptedHex = decrypted.toString(CryptoJS.enc.Hex);

            if (!decryptedHex) {
                // This condition is met for tampered data
                throw new Error("Decryption produced empty output.");
            }
            setDecryptedWithHash(decryptedHex);
        } catch (error) {
            console.error("Decryption error (handled for demo):", error);
            // Instead of showing a user-facing error, we simulate a garbled decryption
            // This allows the user to continue the flow and see the verification fail.
            // We use the tampered ciphertext as the "garbled" output for simplicity.
            setDecryptedWithHash(encryptedMessageForDecrypt); 
            
            // Clear downstream fields since this is a new "decryption" attempt
            setDecryptedMessage('');
            setDecryptedHash('');
            setReHashedMessage('');
        }
    };
    
    const handleTamperMessage = () => {
        if (!encryptedMessageForDecrypt) {
            setError("There is no encrypted message to tamper with.");
            return;
        }
        setError('');
        
        // Clear downstream results to force re-evaluation
        setDecryptedWithHash('');
        setDecryptedMessage('');
        setDecryptedHash('');
        setReHashedMessage('');
        setVerificationStatus('PENDING');

        let tampered = encryptedMessageForDecrypt.split('');
        if (tampered.length > 0) {
            const indexToTamper = Math.floor(tampered.length / 2);
            let char = tampered[indexToTamper];
            
            if (char >= '0' && char < '9') {
                tampered[indexToTamper] = String.fromCharCode(char.charCodeAt(0) + 1);
            } else if (char === '9') {
                tampered[indexToTamper] = '0';
            } else if (char >= 'a' && char < 'f') {
                 tampered[indexToTamper] = String.fromCharCode(char.charCodeAt(0) + 1);
            } else {
                tampered[indexToTamper] = 'a';
            }
            setEncryptedMessageForDecrypt(tampered.join(''));
        }
    };

    const handleSplit = () => {
        if (!decryptedWithHash) {
            setError("There is no decrypted text to split.");
            return;
        }
        const hashLength = 40; // SHA-1 length in hex
        if (decryptedWithHash.length < hashLength) {
            setError("Decrypted text is too short to contain a valid hash.");
            return;
        }
        setError('');
        const msgHex = decryptedWithHash.slice(0, -hashLength);
        const hash = decryptedWithHash.slice(-hashLength);

        try {
            // Attempt to decode the message part from hex
            const msg = CryptoJS.enc.Hex.parse(msgHex).toString(CryptoJS.enc.Utf8);
            setDecryptedMessage(msg);
            setDecryptedHash(hash);
        } catch (error) {
            // This will likely fail for garbled data, which is fine. The user sees gibberish.
            console.error("Error decoding hex message:", error);
            setDecryptedMessage("--- GARBLED DATA ---"); // Show that the message is corrupt
            setDecryptedHash(hash);
        }
    };

    const handleReHash = () => {
        if (!decryptedMessageWithSalt) {
            setError("Cannot re-hash without a decrypted message and salt.");
            return;
        }
        setError('');
        const hash = CryptoJS.SHA1(decryptedMessageWithSalt).toString(CryptoJS.enc.Hex);
        setReHashedMessage(hash);
    };
    
    const handleClear = () => {
        setMessage('');
        resetCryptoState();
        setSelectedUserId('');
    }
    
    const handleUserChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
        setMessage('');
        resetCryptoState();
        setSelectedUserId(e.target.value);
    };

    const renderVerificationStatus = () => {
        switch (verificationStatus) {
            case 'VERIFIED':
                return <h2 className="text-2xl md:text-3xl font-bold text-green-600">MESSAGE VERIFIED</h2>;
            case 'UNVERIFIED':
                return <h2 className="text-2xl md:text-3xl font-bold text-red-600">MESSAGE UNVERIFIED</h2>;
            default:
                return <h2 className="text-xl md:text-2xl font-semibold text-gray-500">Comparing Decrypted Hash Message VS Re Hash Output</h2>;
        }
    };
    
    return (
        <div className="container mx-auto p-4 sm:p-6 lg:p-8 font-sans text-gray-800">
            <header className="flex flex-col sm:flex-row justify-between items-start sm:items-center mb-6 pb-4 border-b border-gray-200">
                <div>
                    <p className="text-lg"><span className="font-semibold">NAME:</span> IVAN</p>
                    <p className="text-lg"><span className="font-semibold">NIM:</span> 203022510007</p>
                    <p className="text-lg"><span className="font-semibold">CLASS:</span> PDK</p>
                </div>
                <div className="mt-4 sm:mt-0">
                    <TelkomUniversityLogo />
                </div>
            </header>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-6 mb-8 bg-white p-4 rounded-lg shadow-sm border border-gray-200">
                <div className="lg:col-span-1">
                    <label htmlFor="user" className="block text-sm font-medium text-gray-700">Select User</label>
                    <select id="user" value={selectedUserId} onChange={handleUserChange} className="mt-1 block w-full pl-3 pr-10 py-2 text-base border border-gray-300 focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm rounded-md bg-white">
                        <option value="" disabled>-- Select a User --</option>
                        {USERS.map(user => <option key={user.id} value={user.id}>{user.name}</option>)}
                    </select>
                </div>
                <div className="lg:col-span-1">
                    <label className="block text-sm font-medium text-gray-700">Salt User</label>
                    <input type="text" readOnly value={selectedUser?.salt || ''} className="mt-1 block w-full px-3 py-2 bg-gray-100 border border-gray-300 rounded-md shadow-sm sm:text-sm"/>
                </div>
                <div className="lg:col-span-1">
                    <label htmlFor="hash-algo" className="block text-sm font-medium text-gray-700">Hash Algorithm</label>
                    <select id="hash-algo" value={hashAlgorithm} disabled className="mt-1 block w-full pl-3 pr-10 py-2 text-base border border-gray-300 focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm rounded-md bg-gray-100 text-gray-500">
                        <option>SHA-1</option>
                    </select>
                </div>
                <div className="lg:col-span-1">
                    <label htmlFor="enc-algo" className="block text-sm font-medium text-gray-700">Encryption Algorithm</label>
                    <select id="enc-algo" value={encryptionAlgorithm} disabled className="mt-1 block w-full pl-3 pr-10 py-2 text-base border border-gray-300 focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm rounded-md bg-gray-100 text-gray-500">
                        <option value="AES-128">AES-128</option>
                    </select>
                </div>
                <div className="lg:col-span-1">
                    <label htmlFor="enc-key" className="block text-sm font-medium text-gray-700">Encrypt Key</label>
                    <input id="enc-key" type="text" value={encryptionKey} onChange={e => setEncryptionKey(e.target.value)} className="mt-1 block w-full px-3 py-2 bg-white border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm" placeholder="16-character key"/>
                </div>
            </div>

            {error && (
                <div className="bg-red-100 border border-red-400 text-red-700 px-4 py-3 rounded-md relative mb-6" role="alert">
                    <strong className="font-bold">Error: </strong>
                    <span className="block sm:inline">{error}</span>
                </div>
            )}

            <main className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                {/* Encrypt Message Panel */}
                <section className="bg-white p-6 rounded-lg shadow-sm border border-gray-200 space-y-4">
                    <h2 className="text-xl font-semibold text-gray-700">Encrypt Message</h2>
                    <hr className="my-2 border-gray-200" />
                    <div className="w-full">
                        <label htmlFor="message-input" className="block text-sm font-medium text-gray-600">Message</label>
                        <textarea id="message-input" value={message} onChange={e => setMessage(e.target.value)} rows={2} className="mt-1 block w-full px-3 py-2 bg-white border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm" placeholder="Please input your message"/>
                    </div>
                    <LabeledDisplay label="Hex (Message)" value={messageHex} placeholder="Hex representation of the message"/>
                    <LabeledDisplay label="Message Concat Salt < M || S >" value={messageWithSalt} placeholder="Message || Salt"/>
                    <div className="text-center">
                        <button onClick={handleHash} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">Hash Message</button>
                    </div>
                    <hr className="border-dashed my-4"/>
                    <LabeledDisplay label="Hash Message Concat Salt < H (M || S) >" value={hashedMessage} placeholder="Output H (M || S) in hexa"/>
                    <LabeledDisplay label="Message Concat Hash < [M || H(M || S)] > in hexa" value={messageWithHash} placeholder="Output Message Concat Ouput Hash in hexa"/>
                     <div className="text-center">
                        <button onClick={handleEncrypt} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">Encrypt Message</button>
                    </div>
                    <hr className="border-dashed my-4"/>
                    <LabeledDisplay label="Encrypted Message < E (K, [M || H (M || S)]) > in hexa" value={encryptedMessage} placeholder="Encrypted Message in hexa" rows={3}/>
                </section>

                {/* Decrypt Message Panel */}
                 <section className="bg-white p-6 rounded-lg shadow-sm border border-gray-200 space-y-4">
                    <h2 className="text-xl font-semibold text-gray-700">Decrypt Message</h2>
                    <hr className="my-2 border-gray-200" />
                    <div className="w-full">
                        <label htmlFor="encrypted-input" className="block text-sm font-medium text-gray-600">Encrypted Message &lt; E (K, [M || H (M || S)]) &gt;</label>
                        <textarea id="encrypted-input" value={encryptedMessageForDecrypt} onChange={e => setEncryptedMessageForDecrypt(e.target.value)} rows={3} className="mt-1 block w-full px-3 py-2 bg-white border border-gray-300 rounded-md shadow-sm focus:outline-none focus:ring-indigo-500 focus:border-indigo-500 sm:text-sm" placeholder="Encrypted Message in hexa"/>
                    </div>
                    <div className="text-center flex items-center justify-center gap-2">
                        <button onClick={handleDecrypt} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">Decrypt Message</button>
                        <button onClick={handleTamperMessage} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-yellow-600 hover:bg-yellow-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-yellow-500">Tamper Message</button>
                    </div>
                    <hr className="border-dashed my-4"/>
                    <LabeledDisplay label="Decrypted Text < [M || H (M || S)]>" value={decryptedWithHash} placeholder="Decrypted Text < [M || H (M || S)]>" />
                    <div className="text-center">
                         <button onClick={handleSplit} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">Split String</button>
                    </div>
                    <hr className="border-dashed my-4"/>
                    <LabeledDisplay label="Decrypted Message <M>" value={decryptedMessage} placeholder="Decrypted Message <M>"/>
                    <LabeledDisplay label="Decrypted Hash Message < H (M || S) >" value={decryptedHash} placeholder="Decrypted Hash Message < H (M || S) >"/>
                    <hr className="border-dashed my-4"/>
                    <LabeledDisplay label="Message Concat Salt < M || S >" value={decryptedMessageWithSalt} placeholder="Message || Salt"/>
                    <div className="text-center">
                        <button onClick={handleReHash} className="px-5 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-indigo-600 hover:bg-indigo-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-indigo-500">Re Hash (Message || Salt)</button>
                    </div>
                    <LabeledDisplay label="Re Hash Output <H (M || S)>" value={reHashedMessage} placeholder="Re Hash Output <H (M || S)>"/>
                </section>
            </main>

            <footer className="text-center mt-10">
                {renderVerificationStatus()}
                <button onClick={handleClear} className="mt-6 px-6 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-white bg-red-600 hover:bg-red-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-red-500">
                    Clear All Form
                </button>
            </footer>
        </div>
    );
};

export default App;
