// Portuguese verses: Bíblia Figueiredo, edição Toma e Lê (tomaele.com.br), CC BY 4.0, excerpts.
// English verses: Douay-Rheims (Challoner), public domain, excerpts. Prayers are traditional.
Object.assign(T.pt,{pray:'Reze agora.',
prayers:['Jesus, eu confio em vós.','Maria, Mãe puríssima, rogai por nós.'],
verses:[['Deus é fiel, o qual não permitirá que vós sejais tentados mais do que podem as vossas forças.','1Cor 10,13'],
['Bem-aventurados os limpos de coração: Porque eles verão a Deus.','Mt 5,8'],
['Cria em mim, ó Deus, um coração puro.','Sl 50(51),12'],
['Vinde a mim todos os que andais em trabalho, e vos achais carregados, e eu vos aliviarei.','Mt 11,28'],
['Perto está o Senhor daqueles que têm o coração atribulado.','Sl 33(34),19'],
['Onde abundou o pecado, superabundou a graça.','Rm 5,20'],
['Tudo posso naquele que me conforta.','Fl 4,13']],
hail:'3 Ave-Marias pela pureza',hailHow:'Reze 3 vezes, a Ave-Maria seguida do pedido:',
hailText:'Ave Maria, cheia de graça, o Senhor é convosco, bendita sois vós entre as mulheres e bendito é o fruto do vosso ventre, Jesus. Santa Maria, Mãe de Deus, rogai por nós, pecadores, agora e na hora da nossa morte. Amém.',
hailAsk:'Por vossa Conceição Imaculada, ó Maria, purificai meu corpo e santificai minha alma.',
mich:'Oração a São Miguel Arcanjo',
michText:'São Miguel Arcanjo, defendei-nos no combate, sede o nosso refúgio contra as maldades e ciladas do demônio. Ordene-lhe Deus, instantemente o pedimos, e vós, príncipe da milícia celeste, pela virtude divina, precipitai no inferno a Satanás e a todos os espíritos malignos que andam pelo mundo para perder as almas. Amém.',
credit:'Versículos: Bíblia Figueiredo, edição Toma e Lê (tomaele.com.br), trechos. Licença CC BY 4.0.'});
Object.assign(T.en,{pray:'Pray now.',
prayers:['Jesus, I trust in you.','Mary, Mother most pure, pray for us.'],
verses:[['God is faithful, who will not suffer you to be tempted above that which you are able.','1 Cor 10:13'],
['Blessed are the clean of heart: for they shall see God.','Mt 5:8'],
['Create a clean heart in me, O God.','Ps 50(51):12'],
['Come to me, all you that labour, and are burdened, and I will refresh you.','Mt 11:28'],
['The Lord is nigh unto them that are of a contrite heart.','Ps 33(34):19'],
['Where sin abounded, grace hath abounded more.','Rom 5:20'],
['I can do all these things in him who strengtheneth me.','Phil 4:13']],
hail:'3 Hail Marys for purity',hailHow:'Pray 3 times, the Hail Mary followed by the request:',
hailText:'Hail Mary, full of grace, the Lord is with thee. Blessed art thou among women, and blessed is the fruit of thy womb, Jesus. Holy Mary, Mother of God, pray for us sinners, now and at the hour of our death. Amen.',
hailAsk:'By thy pure and Immaculate Conception, O Mary, make my body pure and my soul holy.',
mich:'Prayer to Saint Michael',
michText:'Saint Michael the Archangel, defend us in battle. Be our protection against the wickedness and snares of the devil. May God rebuke him, we humbly pray, and do thou, O Prince of the heavenly host, by the power of God, cast into hell Satan and all the evil spirits who prowl about the world seeking the ruin of souls. Amen.',
credit:'Verses: Douay-Rheims Bible, excerpts.'});
let turn=Math.floor(Math.random()*14);
try{const n=parseInt(localStorage.getItem('lumen.turn'),10);if(n>=0)turn=n+1;localStorage.setItem('lumen.turn',turn)}catch(e){}
faith=()=>{const x=T[L],v=x.verses[turn%x.verses.length];$('v').textContent=v[0];$('ref').textContent=v[1];$('prayer').textContent=x.prayers[turn%x.prayers.length]};
