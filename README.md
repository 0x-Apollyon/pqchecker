```
 ██▓███    █████      ▄████▄   ██░ ██ ▓█████  ▄████▄   ██ ▄█▀
▓██░  ██▒▒██▓  ██▒   ▒██▀ ▀█  ▓██░ ██▒▓█   ▀ ▒██▀ ▀█   ██▄█▒ 
▓██░ ██▓▒▒██▒  ██░   ▒▓█    ▄ ▒██▀▀██░▒███   ▒▓█    ▄ ▓███▄░ 
▒██▄█▓▒ ▒░██  █▀ ░   ▒▓▓▄ ▄██▒░▓█ ░██ ▒▓█  ▄ ▒▓▓▄ ▄██▒▓██ █▄ 
▒██▒ ░  ░░▒███▒█▄    ▒ ▓███▀ ░░▓█▒░██▓░▒████▒▒ ▓███▀ ░▒██▒ █▄
▒▓▒░ ░  ░░░ ▒▒░ ▒    ░ ░▒ ▒  ░ ▒ ░░▒░▒░░ ▒░ ░░ ░▒ ▒  ░▒ ▒▒ ▓▒
░▒ ░      ░ ▒░  ░      ░  ▒    ▒ ░▒░ ░ ░ ░  ░  ░  ▒   ░ ░▒ ▒░
░░          ░   ░    ░         ░  ░░ ░   ░   ░        ░ ░░ ░ 
             ░       ░ ░       ░  ░  ░   ░  ░░ ░      ░  ░   
                     ░                       ░               
```

# PQCheck: Check if a website uses Post-Quantum Encryption

Recently there has been lot of FUD on Xitter about AI labs cracking RSA/ECC. While I personally believe its cap, Im just a nobody on the interwebs and you shouldnt take my word for it. Even if you believe its true, freaking out doesnt help anyone. As a sysadmin, your servers wont magically start using PQC if the only thing you do is panic on social media. <br>

This tool is primary made for devs and sysadmins to check if their websites/servers use PQC. If they dont, prepare for cosmic anhillation at the hands of the-silicon-that-hates (just change to something safer). <br>

Dont know what to change to, there are some good options
- X25519MLKEM768: MLKEM768 first, X25519 second
- SecP256r1MLKEM768: SecP256r1 (NIST-pilled) first, MLKEM768 second
- SecP384r1MLKEM1024: SecP256r1MLKEM768 but beefier and slower



