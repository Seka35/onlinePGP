/**
 * Embedded fictional identity data for the fake name and address tools.
 * Given names and surnames are common public-domain-style lists compiled for
 * this site. Street names are fictional. City and region names are real
 * geographic facts used only to format test addresses. No external API.
 */
(function (root) {
    "use strict";

    function bytes(n) {
        var buf = new Uint8Array(n);
        (root.crypto || window.crypto).getRandomValues(buf);
        return buf;
    }
    function randInt(min, max) {
        var span = max - min + 1;
        var buf = bytes(4);
        var v = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
        return min + (v % span);
    }
    function pick(arr) { return arr[randInt(0, arr.length - 1)]; }
    function digits(n, width) {
        var s = String(n);
        while (s.length < width) s = "0" + s;
        return s;
    }
    function letter() {
        return String.fromCharCode(65 + randInt(0, 25));
    }

    var DOMAINS = ["example.test", "inbox.test", "mail.test", "demo.test"];

    function usPhone() {
        var area = pick(["212","312","415","617","206","305","404","512","602","720","313","503"]);
        return "(" + area + ") 555-01" + digits(randInt(0, 99), 2);
    }
    function caPhone() {
        var area = pick(["416","604","514","403","613","778","438"]);
        return "(" + area + ") 555-01" + digits(randInt(0, 99), 2);
    }

    var LOCALES = {
        US: {
            name: "United States",
            firstMale: "James,Robert,John,Michael,David,William,Richard,Joseph,Thomas,Christopher,Charles,Daniel,Matthew,Anthony,Mark,Steven,Andrew,Paul,Joshua,Kevin,Brian,George,Timothy,Ronald,Edward,Jason,Jeffrey,Ryan,Jacob,Gary,Nicholas,Eric,Stephen,Jonathan,Larry,Justin,Scott,Brandon,Samuel,Benjamin".split(","),
            firstFemale: "Mary,Patricia,Jennifer,Linda,Elizabeth,Barbara,Susan,Jessica,Sarah,Karen,Lisa,Nancy,Betty,Margaret,Sandra,Ashley,Kimberly,Emily,Donna,Michelle,Dorothy,Carol,Amanda,Melissa,Deborah,Stephanie,Rebecca,Sharon,Laura,Cynthia,Kathleen,Amy,Angela,Shirley,Anna,Brenda,Pamela,Emma,Nicole,Helen".split(","),
            last: "Smith,Johnson,Williams,Brown,Jones,Garcia,Miller,Davis,Rodriguez,Martinez,Hernandez,Lopez,Gonzalez,Wilson,Anderson,Thomas,Taylor,Moore,Jackson,Martin,Lee,Perez,Thompson,White,Harris,Sanchez,Clark,Ramirez,Lewis,Robinson,Walker,Young,Allen,King,Wright,Scott,Torres,Nguyen,Hill,Flores".split(","),
            streets: "Maple,Cedar,Oak,Pine,Willow,Harbor,Summit,Lakeside,Birch,Chestnut,Elm,Magnolia,Riverbend,Fairview,Sunset,Highland,Meadow,Canyon,Orchard,Brookside".split(","),
            streetTypes: "Street,Avenue,Drive,Road,Lane,Court,Way,Place,Boulevard,Circle".split(","),
            regionLabel: "State",
            postalLabel: "ZIP code",
            cities: [
                { city: "New York", region: "NY", postal: function () { return String(randInt(10001, 10282)); } },
                { city: "Los Angeles", region: "CA", postal: function () { return String(randInt(90001, 90089)); } },
                { city: "Chicago", region: "IL", postal: function () { return String(randInt(60601, 60654)); } },
                { city: "Houston", region: "TX", postal: function () { return String(randInt(77001, 77032)); } },
                { city: "Phoenix", region: "AZ", postal: function () { return String(randInt(85001, 85044)); } },
                { city: "Philadelphia", region: "PA", postal: function () { return String(randInt(19101, 19154)); } },
                { city: "San Antonio", region: "TX", postal: function () { return String(randInt(78201, 78230)); } },
                { city: "San Diego", region: "CA", postal: function () { return String(randInt(92101, 92123)); } },
                { city: "Dallas", region: "TX", postal: function () { return String(randInt(75201, 75220)); } },
                { city: "San Jose", region: "CA", postal: function () { return String(randInt(95110, 95136)); } },
                { city: "Austin", region: "TX", postal: function () { return String(randInt(78701, 78735)); } },
                { city: "Seattle", region: "WA", postal: function () { return String(randInt(98101, 98119)); } },
                { city: "Denver", region: "CO", postal: function () { return String(randInt(80201, 80220)); } },
                { city: "Boston", region: "MA", postal: function () { return digits(randInt(2108, 2215), 5); } },
                { city: "Portland", region: "OR", postal: function () { return String(randInt(97201, 97220)); } },
                { city: "Miami", region: "FL", postal: function () { return String(randInt(33101, 33136)); } }
            ],
            phone: usPhone
        },
        GB: {
            name: "United Kingdom",
            firstMale: "Oliver,George,Harry,Jack,Charlie,Thomas,Oscar,William,James,Daniel,Henry,Arthur,Leo,Alfie,Freddie,Alexander,Lucas,Edward,Theo,Finn".split(","),
            firstFemale: "Olivia,Amelia,Isla,Ava,Emily,Sophia,Grace,Mia,Poppy,Ella,Lily,Chloe,Freya,Isabelle,Evie,Sophie,Charlotte,Daisy,Phoebe,Ruby".split(","),
            last: "Smith,Jones,Williams,Taylor,Brown,Davies,Wilson,Evans,Thomas,Johnson,Roberts,Walker,Wright,Thompson,Robinson,White,Hughes,Edwards,Green,Hall,Lewis,Clarke,Turner,Scott,Baker".split(","),
            streets: "High,Station,Church,Mill,Victoria,Queen,King,Chapel,Park,London,Manor,Green,York,Albert,Windsor,Castle,Grove,Meadow,Oak,Bridge".split(","),
            streetTypes: "Street,Road,Lane,Avenue,Close,Drive,Way,Gardens,Place,Crescent".split(","),
            regionLabel: "County",
            postalLabel: "Postcode",
            cities: [
                { city: "London", region: "Greater London", postal: function () { return "SW" + randInt(1, 19) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Manchester", region: "Greater Manchester", postal: function () { return "M" + randInt(1, 20) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Birmingham", region: "West Midlands", postal: function () { return "B" + randInt(1, 20) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Leeds", region: "West Yorkshire", postal: function () { return "LS" + randInt(1, 16) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Glasgow", region: "Scotland", postal: function () { return "G" + randInt(1, 12) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Edinburgh", region: "Scotland", postal: function () { return "EH" + randInt(1, 16) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Bristol", region: "England", postal: function () { return "BS" + randInt(1, 16) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Cardiff", region: "Wales", postal: function () { return "CF" + randInt(10, 24) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Belfast", region: "Northern Ireland", postal: function () { return "BT" + randInt(1, 17) + " " + randInt(1, 9) + letter() + letter(); } },
                { city: "Liverpool", region: "Merseyside", postal: function () { return "L" + randInt(1, 12) + " " + randInt(1, 9) + letter() + letter(); } }
            ],
            phone: function () { return "07700 900" + digits(randInt(0, 999), 3); }
        },
        CA: {
            name: "Canada",
            firstMale: "Liam,Noah,Lucas,Benjamin,William,Logan,Ethan,Oliver,Jacob,James,Alexander,Daniel,Owen,Jack,Nathan,Samuel,Thomas,Ryan,Matthew,Leo".split(","),
            firstFemale: "Olivia,Emma,Charlotte,Amelia,Sophia,Chloe,Mia,Ava,Isla,Emily,Abigail,Harper,Ella,Grace,Zoey,Lily,Hannah,Sophie,Aria,Maya".split(","),
            last: "Smith,Brown,Tremblay,Martin,Roy,Wilson,MacDonald,Taylor,Campbell,Anderson,Gagnon,Morin,Lee,Young,King,Scott,Wright,Cote,Bouchard,Gauthier".split(","),
            streets: "Maple,King,Queen,Main,Pine,Cedar,Lake,River,Rue Saint-Paul,Bay,Front,Wellington,Rideau,Granville,Robson".split(","),
            streetTypes: "Street,Avenue,Road,Drive,Boulevard,Lane,Court,Way".split(","),
            regionLabel: "Province",
            postalLabel: "Postal code",
            cities: [
                { city: "Toronto", region: "ON", postal: function () { return "M5V " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Montreal", region: "QC", postal: function () { return "H2X " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Vancouver", region: "BC", postal: function () { return "V6B " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Calgary", region: "AB", postal: function () { return "T2P " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Ottawa", region: "ON", postal: function () { return "K1A " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Edmonton", region: "AB", postal: function () { return "T5J " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Winnipeg", region: "MB", postal: function () { return "R3C " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Quebec City", region: "QC", postal: function () { return "G1R " + randInt(1, 9) + letter() + digits(randInt(0, 9), 1); } }
            ],
            phone: caPhone
        },
        AU: {
            name: "Australia",
            firstMale: "Oliver,Noah,Jack,William,Leo,Henry,Charlie,Thomas,Lucas,Harrison,Alexander,James,Liam,Cooper,Max,Isaac,Hunter,Oscar,Archie,Harry".split(","),
            firstFemale: "Charlotte,Olivia,Amelia,Isla,Mia,Ava,Grace,Willow,Chloe,Sophie,Emily,Zoe,Harper,Matilda,Ruby,Ella,Ivy,Lily,Evie,Sienna".split(","),
            last: "Smith,Jones,Williams,Brown,Wilson,Taylor,Johnson,White,Martin,Anderson,Thompson,Nguyen,Walker,Harris,Lee,Ryan,Robinson,Kelly,King,Wright".split(","),
            streets: "George,Collins,Queen,Chapel,Flinders,Oxford,King,Harbour,Pacific,Beach,River,Park,Station,Albert,Victoria".split(","),
            streetTypes: "Street,Road,Avenue,Drive,Parade,Way,Circuit,Place,Lane".split(","),
            regionLabel: "State",
            postalLabel: "Postcode",
            cities: [
                { city: "Sydney", region: "NSW", postal: function () { return String(randInt(2000, 2050)); } },
                { city: "Melbourne", region: "VIC", postal: function () { return String(randInt(3000, 3050)); } },
                { city: "Brisbane", region: "QLD", postal: function () { return String(randInt(4000, 4014)); } },
                { city: "Perth", region: "WA", postal: function () { return String(randInt(6000, 6010)); } },
                { city: "Adelaide", region: "SA", postal: function () { return String(randInt(5000, 5010)); } },
                { city: "Canberra", region: "ACT", postal: function () { return String(randInt(2600, 2612)); } },
                { city: "Hobart", region: "TAS", postal: function () { return String(randInt(7000, 7008)); } }
            ],
            phone: function () { return "04" + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 999), 3); }
        },
        FR: {
            name: "France",
            firstMale: "Jean,Louis,Pierre,Antoine,Hugo,Lucas,Louis,Gabriel,Nathan,Leo,Raphael,Arthur,Jules,Adam,Paul,Victor,Theo,Maxime,Alexandre,Nicolas".split(","),
            firstFemale: "Marie,Camille,Lea,Chloe,Manon,Ines,Jade,Louise,Emma,Alice,Juliette,Clara,Sarah,Eva,Lola,Anais,Pauline,Charlotte,Zoe,Margaux".split(","),
            last: "Martin,Bernard,Thomas,Petit,Robert,Richard,Durand,Dubois,Moreau,Laurent,Simon,Michel,Lefebvre,Leroy,Roux,David,Bertrand,Morel,Fournier,Girard".split(","),
            streets: "de la Paix,Victor Hugo,des Lilas,de Rivoli,Saint-Michel,de la Republique,des Ecoles,du Faubourg,de l'Eglise,des Fleurs,Jean Jaures,de la Gare".split(","),
            streetTypes: "Rue,Avenue,Boulevard,Impasse,Place,Allée,Chemin".split(","),
            regionLabel: "Department",
            postalLabel: "Code postal",
            cities: [
                { city: "Paris", region: "Paris", postal: function () { return "750" + digits(randInt(1, 20), 2); } },
                { city: "Lyon", region: "Rhone", postal: function () { return "6900" + digits(randInt(1, 9), 1); } },
                { city: "Marseille", region: "Bouches-du-Rhone", postal: function () { return "1300" + digits(randInt(1, 9), 1); } },
                { city: "Toulouse", region: "Haute-Garonne", postal: function () { return "31000"; } },
                { city: "Bordeaux", region: "Gironde", postal: function () { return "33000"; } },
                { city: "Lille", region: "Nord", postal: function () { return "59000"; } },
                { city: "Nantes", region: "Loire-Atlantique", postal: function () { return "44000"; } },
                { city: "Strasbourg", region: "Bas-Rhin", postal: function () { return "67000"; } }
            ],
            phone: function () { return "06 " + [0,0,0,0].map(function () { return digits(randInt(0, 99), 2); }).join(" "); }
        },
        DE: {
            name: "Germany",
            firstMale: "Lukas,Felix,Maximilian,Paul,Jonas,Leon,Tim,Ben,Noah,Elias,Finn,Luis,Luca,Julian,David,Niklas,Jan,Simon,Tobias,Alexander".split(","),
            firstFemale: "Emma,Mia,Hannah,Sofia,Emilia,Lina,Marie,Anna,Lea,Emily,Sophie,Clara,Luisa,Johanna,Lara,Nele,Amelie,Lilly,Pia,Laura".split(","),
            last: "Muller,Schmidt,Schneider,Fischer,Weber,Meyer,Wagner,Becker,Schulz,Hoffmann,Schafer,Koch,Bauer,Richter,Klein,Wolf,Schroeder,Neumann,Schwarz,Zimmermann".split(","),
            streets: "Haupt,Bahnhof,Garten,Schul,Kirch,Wald,Berg,Linden,Rosen,Goethe,Schiller,Berliner,Mozart,Park,Feld".split(","),
            streetTypes: "strasse,weg,platz,allee,ring,gasse".split(","),
            regionLabel: "State",
            postalLabel: "Postleitzahl",
            cities: [
                { city: "Berlin", region: "Berlin", postal: function () { return String(randInt(10115, 10439)); } },
                { city: "Munich", region: "Bavaria", postal: function () { return String(randInt(80331, 80999)); } },
                { city: "Hamburg", region: "Hamburg", postal: function () { return String(randInt(20095, 20539)); } },
                { city: "Cologne", region: "North Rhine-Westphalia", postal: function () { return String(randInt(50667, 51149)); } },
                { city: "Frankfurt", region: "Hesse", postal: function () { return String(randInt(60306, 60599)); } },
                { city: "Stuttgart", region: "Baden-Wurttemberg", postal: function () { return String(randInt(70173, 70619)); } },
                { city: "Dusseldorf", region: "North Rhine-Westphalia", postal: function () { return String(randInt(40210, 40599)); } },
                { city: "Leipzig", region: "Saxony", postal: function () { return digits(randInt(4103, 4361), 5); } }
            ],
            phone: function () { return "+49 30 " + digits(randInt(0, 9999999), 7); },
            streetJoin: "de-suffix"
        },
        ES: {
            name: "Spain",
            firstMale: "Antonio,Manuel,Jose,Francisco,David,Juan,Javier,Daniel,Carlos,Alejandro,Pablo,Sergio,Alberto,Miguel,Adrian,Diego,Rafael,Alvaro,Ivan,Luis".split(","),
            firstFemale: "Maria,Carmen,Ana,Laura,Lucia,Marta,Paula,Elena,Sara,Cristina,Patricia,Isabel,Andrea,Alba,Natalia,Irene,Sandra,Raquel,Nuria,Claudia".split(","),
            last: "Garcia,Rodriguez,Gonzalez,Fernandez,Lopez,Martinez,Sanchez,Perez,Gomez,Martin,Jimenez,Ruiz,Hernandez,Diaz,Moreno,Alvarez,Munoz,Romero,Alonso,Gutierrez".split(","),
            streets: "Mayor,de la Paz,del Sol,Gran Via,de Alcala,de Serrano,del Carmen,Nueva,de la Iglesia,San Juan,de Colon,de la Fuente".split(","),
            streetTypes: "Calle,Avenida,Plaza,Paseo,Camino,Carrera".split(","),
            regionLabel: "Province",
            postalLabel: "Codigo postal",
            cities: [
                { city: "Madrid", region: "Madrid", postal: function () { return "280" + digits(randInt(1, 54), 2); } },
                { city: "Barcelona", region: "Barcelona", postal: function () { return "080" + digits(randInt(1, 36), 2); } },
                { city: "Valencia", region: "Valencia", postal: function () { return "460" + digits(randInt(1, 25), 2); } },
                { city: "Seville", region: "Seville", postal: function () { return "410" + digits(randInt(1, 20), 2); } },
                { city: "Bilbao", region: "Biscay", postal: function () { return "480" + digits(randInt(1, 15), 2); } },
                { city: "Zaragoza", region: "Zaragoza", postal: function () { return "500" + digits(randInt(1, 18), 2); } },
                { city: "Malaga", region: "Malaga", postal: function () { return "290" + digits(randInt(1, 16), 2); } }
            ],
            phone: function () { return "6" + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 999), 3); }
        },
        IT: {
            name: "Italy",
            firstMale: "Luca,Alessandro,Andrea,Matteo,Lorenzo,Marco,Davide,Francesco,Giuseppe,Giovanni,Antonio,Stefano,Paolo,Riccardo,Simone,Federico,Gabriele,Nicola,Pietro,Carlo".split(","),
            firstFemale: "Giulia,Sofia,Aurora,Alice,Ginevra,Emma,Giorgia,Greta,Martina,Chiara,Francesca,Sara,Anna,Elena,Valentina,Alessia,Elisa,Ilaria,Serena,Lucia".split(","),
            last: "Rossi,Russo,Ferrari,Esposito,Bianchi,Romano,Colombo,Ricci,Marino,Greco,Bruno,Gallo,Conti,De Luca,Mancini,Costa,Giordano,Rizzo,Lombardi,Moretti".split(","),
            streets: "Roma,Garibaldi,Dante,Mazzini,Verdi,Cavour,Milano,Garibaldi,della Repubblica,San Marco,del Corso,Vittorio Emanuele".split(","),
            streetTypes: "Via,Viale,Piazza,Corso,Largo,Vicolo".split(","),
            regionLabel: "Region",
            postalLabel: "CAP",
            cities: [
                { city: "Rome", region: "Lazio", postal: function () { return "001" + digits(randInt(18, 99), 2); } },
                { city: "Milan", region: "Lombardy", postal: function () { return "201" + digits(randInt(21, 62), 2); } },
                { city: "Naples", region: "Campania", postal: function () { return "801" + digits(randInt(21, 47), 2); } },
                { city: "Turin", region: "Piedmont", postal: function () { return "101" + digits(randInt(21, 56), 2); } },
                { city: "Florence", region: "Tuscany", postal: function () { return "501" + digits(randInt(21, 45), 2); } },
                { city: "Bologna", region: "Emilia-Romagna", postal: function () { return "401" + digits(randInt(21, 41), 2); } },
                { city: "Venice", region: "Veneto", postal: function () { return "301" + digits(randInt(21, 35), 2); } }
            ],
            phone: function () { return "3" + digits(randInt(20, 89), 2) + " " + digits(randInt(0, 9999999), 7); }
        },
        NL: {
            name: "Netherlands",
            firstMale: "Daan,Sem,Luuk,Lucas,Levi,Finn,Bram,Noah,Jesse,Thijs,Lars,Ruben,Thomas,Tim,Max,Mees,Sven,Jens,Niels,Stijn".split(","),
            firstFemale: "Emma,Tess,Sophie,Julia,Anna,Lisa,Lotte,Sanne,Eva,Noa,Sara,Iris,Fleur,Mila,Zoe,Evi,Liv,Isa,Luna,Fenna".split(","),
            last: "de Jong,Jansen,de Vries,van den Berg,Bakker,Janssen,Visser,Smit,Meijer,de Boer,Mulder,de Groot,Bos,Vos,Peters,Hendriks,van Leeuwen,Dekker,Brouwer,de Wit".split(","),
            streets: "Kerk,Dorps,School,Molen,Lindelaan,Kerkstraat,Stations,Nieuw,Prinsengracht,Herengracht,Keizersgracht,Jordaan".split(","),
            streetTypes: "straat,weg,laan,plein,gracht,kade".split(","),
            regionLabel: "Province",
            postalLabel: "Postcode",
            cities: [
                { city: "Amsterdam", region: "North Holland", postal: function () { return digits(randInt(1011, 1109), 4) + " " + letter() + letter(); } },
                { city: "Rotterdam", region: "South Holland", postal: function () { return digits(randInt(3011, 3089), 4) + " " + letter() + letter(); } },
                { city: "The Hague", region: "South Holland", postal: function () { return digits(randInt(2511, 2599), 4) + " " + letter() + letter(); } },
                { city: "Utrecht", region: "Utrecht", postal: function () { return digits(randInt(3511, 3585), 4) + " " + letter() + letter(); } },
                { city: "Eindhoven", region: "North Brabant", postal: function () { return digits(randInt(5611, 5658), 4) + " " + letter() + letter(); } },
                { city: "Groningen", region: "Groningen", postal: function () { return digits(randInt(9711, 9748), 4) + " " + letter() + letter(); } }
            ],
            phone: function () { return "06 " + digits(randInt(0, 99999999), 8); },
            streetJoin: "de-suffix"
        },
        BE: {
            name: "Belgium",
            firstMale: "Lucas,Louis,Noah,Arthur,Adam,Victor,Liam,Jules,Mohamed,Finn,Leon,Alexandre,Nathan,Mathis,Theo".split(","),
            firstFemale: "Emma,Louise,Olivia,Mila,Alice,Juliette,Elena,Lina,Sofia,Elise,Camille,Chloe,Anna,Lea,Zoe".split(","),
            last: "Peeters,Janssens,Maes,Jacobs,Mertens,Willems,Claes,Goossens,Wouters,De Smet,Dubois,Lambert,Dupont,Simon,Martin".split(","),
            streets: "de la Station,de l'Eglise,Neuve,Royale,de la Loi,Louise,du Commerce,des Arts,Meir,Steenstraat".split(","),
            streetTypes: "Rue,Avenue,Boulevard,Place,Chaussee".split(","),
            regionLabel: "Region",
            postalLabel: "Postal code",
            cities: [
                { city: "Brussels", region: "Brussels", postal: function () { return String(randInt(1000, 1210)); } },
                { city: "Antwerp", region: "Flanders", postal: function () { return String(randInt(2000, 2140)); } },
                { city: "Ghent", region: "Flanders", postal: function () { return String(randInt(9000, 9050)); } },
                { city: "Liege", region: "Wallonia", postal: function () { return String(randInt(4000, 4032)); } },
                { city: "Bruges", region: "Flanders", postal: function () { return "8000"; } },
                { city: "Namur", region: "Wallonia", postal: function () { return "5000"; } }
            ],
            phone: function () { return "047" + digits(randInt(0, 9), 1) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2); }
        },
        PT: {
            name: "Portugal",
            firstMale: "Joao,Pedro,Miguel,Tiago,Rui,Andre,Diogo,Francisco,Goncalo,Ricardo,Paulo,Bruno,Nuno,Luis,Carlos".split(","),
            firstFemale: "Maria,Ana,Ines,Sofia,Beatriz,Mariana,Catarina,Sara,Joana,Laura,Rita,Marta,Carolina,Teresa,Francisca".split(","),
            last: "Silva,Santos,Ferreira,Pereira,Oliveira,Costa,Rodrigues,Martins,Jesus,Sousa,Fernandes,Goncalves,Gomes,Lopes,Marques".split(","),
            streets: "da Liberdade,de Santa Catarina,do Comercio,da Escola,da Igreja,da Republica,do Sol,das Flores,do Mar,da Ponte".split(","),
            streetTypes: "Rua,Avenida,Praca,Travessa,Largo,Estrada".split(","),
            regionLabel: "District",
            postalLabel: "Codigo postal",
            cities: [
                { city: "Lisbon", region: "Lisbon", postal: function () { return "1000-" + digits(randInt(1, 300), 3); } },
                { city: "Porto", region: "Porto", postal: function () { return "4000-" + digits(randInt(1, 200), 3); } },
                { city: "Braga", region: "Braga", postal: function () { return "4700-" + digits(randInt(1, 150), 3); } },
                { city: "Coimbra", region: "Coimbra", postal: function () { return "3000-" + digits(randInt(1, 150), 3); } },
                { city: "Faro", region: "Faro", postal: function () { return "8000-" + digits(randInt(1, 150), 3); } },
                { city: "Funchal", region: "Madeira", postal: function () { return "9000-" + digits(randInt(1, 150), 3); } }
            ],
            phone: function () { return "91" + digits(randInt(0, 9), 1) + " " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 999), 3); }
        },
        PL: {
            name: "Poland",
            firstMale: "Piotr,Krzysztof,Andrzej,Jan,Tomasz,Pawel,Michal,Adam,Marcin,Stanislaw,Marek,Jakub,Wojciech,Lukasz,Grzegorz".split(","),
            firstFemale: "Anna,Maria,Katarzyna,Malgorzata,Agnieszka,Barbara,Ewa,Krystyna,Magdalena,Elzbieta,Joanna,Aleksandra,Monika,Natalia,Zuzanna".split(","),
            last: "Nowak,Kowalski,Wisniewski,Wojcik,Kowalczyk,Kaminski,Lewandowski,Zielinski,Szymanski,Wozniak,Dabrowski,Kozlowski,Jankowski,Mazur,Kwiatkowski".split(","),
            streets: "Glowna,Koscielna,Szkolna,Lipowa,Ogrodowa,Sloneczna,Polna,Kwiatowa,Leśna,Warszawska,Krakowska,Mickiewicza".split(","),
            streetTypes: "ulica,aleja,plac".split(","),
            regionLabel: "Voivodeship",
            postalLabel: "Kod pocztowy",
            cities: [
                { city: "Warsaw", region: "Mazovia", postal: function () { return "00-" + digits(randInt(1, 999), 3); } },
                { city: "Krakow", region: "Lesser Poland", postal: function () { return "31-" + digits(randInt(1, 999), 3); } },
                { city: "Gdansk", region: "Pomerania", postal: function () { return "80-" + digits(randInt(1, 899), 3); } },
                { city: "Wroclaw", region: "Lower Silesia", postal: function () { return "50-" + digits(randInt(1, 599), 3); } },
                { city: "Poznan", region: "Greater Poland", postal: function () { return "60-" + digits(randInt(1, 699), 3); } },
                { city: "Lodz", region: "Lodz", postal: function () { return "90-" + digits(randInt(1, 599), 3); } }
            ],
            phone: function () { return "+48 " + digits(randInt(500, 899), 3) + " " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 999), 3); }
        },
        BR: {
            name: "Brazil",
            firstMale: "Joao,Pedro,Lucas,Gabriel,Matheus,Rafael,Gustavo,Felipe,Bruno,Carlos,Thiago,Andre,Rodrigo,Marcos,Daniel".split(","),
            firstFemale: "Maria,Ana,Julia,Beatriz,Larissa,Fernanda,Camila,Amanda,Leticia,Patricia,Aline,Juliana,Carolina,Mariana,Isabela".split(","),
            last: "Silva,Santos,Oliveira,Souza,Rodrigues,Ferreira,Alves,Pereira,Lima,Gomes,Costa,Ribeiro,Martins,Carvalho,Almeida".split(","),
            streets: "das Flores,do Sol,da Paz,Sao Joao,da Liberdade,do Comercio,das Palmeiras,Amazonas,Brasil,dos Andradas".split(","),
            streetTypes: "Rua,Avenida,Travessa,Praca,Alameda".split(","),
            regionLabel: "State",
            postalLabel: "CEP",
            cities: [
                { city: "Sao Paulo", region: "SP", postal: function () { return digits(randInt(1000, 5999), 5) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Rio de Janeiro", region: "RJ", postal: function () { return "2" + digits(randInt(0, 3999), 4) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Belo Horizonte", region: "MG", postal: function () { return "30" + digits(randInt(0, 999), 3) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Brasilia", region: "DF", postal: function () { return "70" + digits(randInt(0, 999), 3) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Salvador", region: "BA", postal: function () { return "40" + digits(randInt(0, 999), 3) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Curitiba", region: "PR", postal: function () { return "80" + digits(randInt(0, 999), 3) + "-" + digits(randInt(0, 999), 3); } },
                { city: "Porto Alegre", region: "RS", postal: function () { return "90" + digits(randInt(0, 999), 3) + "-" + digits(randInt(0, 999), 3); } }
            ],
            phone: function () { return "(" + pick(["11","21","31","41","51","61","71"]) + ") 9" + digits(randInt(0, 9999), 4) + "-" + digits(randInt(0, 9999), 4); }
        },
        IN: {
            name: "India",
            firstMale: "Aarav,Vivaan,Aditya,Vihaan,Arjun,Sai,Reyansh,Ayaan,Krishna,Ishaan,Rohan,Rahul,Amit,Nikhil,Karan,Dev,Ankit,Siddharth,Harsh,Yash".split(","),
            firstFemale: "Aadhya,Ananya,Diya,Myra,Aarohi,Anika,Ira,Sara,Navya,Pari,Priya,Neha,Pooja,Kavya,Isha,Riya,Sneha,Meera,Anjali,Tanvi".split(","),
            last: "Sharma,Verma,Patel,Singh,Kumar,Gupta,Shah,Mehta,Joshi,Nair,Reddy,Iyer,Chopra,Kapoor,Malhotra,Das,Banerjee,Khan,Agarwal,Rao".split(","),
            streets: "MG Road,Nehru,Gandhi,Park,Station,Temple,Lake,Market,Linking,Brigade,Civil Lines,Residency".split(","),
            streetTypes: "Road,Street,Marg,Lane,Nagar,Avenue".split(","),
            regionLabel: "State",
            postalLabel: "PIN code",
            cities: [
                { city: "Mumbai", region: "Maharashtra", postal: function () { return "400" + digits(randInt(1, 99), 3); } },
                { city: "Delhi", region: "Delhi", postal: function () { return "110" + digits(randInt(1, 96), 3); } },
                { city: "Bengaluru", region: "Karnataka", postal: function () { return "560" + digits(randInt(1, 99), 3); } },
                { city: "Hyderabad", region: "Telangana", postal: function () { return "500" + digits(randInt(1, 90), 3); } },
                { city: "Chennai", region: "Tamil Nadu", postal: function () { return "600" + digits(randInt(1, 90), 3); } },
                { city: "Kolkata", region: "West Bengal", postal: function () { return "700" + digits(randInt(1, 90), 3); } },
                { city: "Pune", region: "Maharashtra", postal: function () { return "411" + digits(randInt(1, 60), 3); } }
            ],
            phone: function () { return "+91 " + pick(["98","99","97","96"]) + digits(randInt(0, 99999999), 8); }
        },
        JP: {
            name: "Japan",
            firstMale: "Haruto,Yuto,Sota,Yuki,Hayato,Ren,Riku,Kenta,Daiki,Sho,Takumi,Kaito,Soma,Itsuki,Minato".split(","),
            firstFemale: "Yui,Aoi,Hina,Sakura,Yuna,Mio,Rin,Mei,Akari,Hana,Koharu,Ichika,Saki,Nanami,Miyu".split(","),
            last: "Sato,Suzuki,Takahashi,Tanaka,Watanabe,Ito,Yamamoto,Nakamura,Kobayashi,Kato,Yoshida,Yamada,Sasaki,Yamaguchi,Matsumoto".split(","),
            streets: "Sakura,Midori,Ume,Fuji,Kashiwa,Aoba,Hinoki,Momiji,Nishi,Higashi".split(","),
            streetTypes: "Dori,Street".split(","),
            regionLabel: "Prefecture",
            postalLabel: "Postal code",
            cities: [
                { city: "Tokyo", region: "Tokyo", postal: function () { return "100-" + digits(randInt(1, 8999), 4); } },
                { city: "Osaka", region: "Osaka", postal: function () { return "530-" + digits(randInt(1, 9999), 4); } },
                { city: "Yokohama", region: "Kanagawa", postal: function () { return "220-" + digits(randInt(1, 9999), 4); } },
                { city: "Nagoya", region: "Aichi", postal: function () { return "460-" + digits(randInt(1, 9999), 4); } },
                { city: "Sapporo", region: "Hokkaido", postal: function () { return "060-" + digits(randInt(1, 9999), 4); } },
                { city: "Fukuoka", region: "Fukuoka", postal: function () { return "810-" + digits(randInt(1, 9999), 4); } },
                { city: "Kyoto", region: "Kyoto", postal: function () { return "600-" + digits(randInt(1, 9999), 4); } }
            ],
            phone: function () { return "090-" + digits(randInt(0, 9999), 4) + "-" + digits(randInt(0, 9999), 4); }
        },
        MX: {
            name: "Mexico",
            firstMale: "Santiago,Mateo,Sebastian,Diego,Leonardo,Miguel,Alejandro,Daniel,Emiliano,Luis,Carlos,Jorge,Fernando,Ricardo,Andres".split(","),
            firstFemale: "Sofia,Maria,Valentina,Camila,Ximena,Victoria,Regina,Renata,Fernanda,Lucia,Isabella,Daniela,Ana,Paola,Andrea".split(","),
            last: "Hernandez,Garcia,Martinez,Lopez,Gonzalez,Perez,Rodriguez,Sanchez,Ramirez,Cruz,Flores,Gomez,Morales,Reyes,Torres".split(","),
            streets: "Reforma,Juarez,Hidalgo,Morelos,Insurgentes,Independencia,5 de Mayo,Madero,Zaragoza,Allende".split(","),
            streetTypes: "Calle,Avenida,Boulevard,Calzada,Privada".split(","),
            regionLabel: "State",
            postalLabel: "Codigo postal",
            cities: [
                { city: "Mexico City", region: "CDMX", postal: function () { return digits(randInt(1000, 16999), 5); } },
                { city: "Guadalajara", region: "Jalisco", postal: function () { return digits(randInt(44100, 44999), 5); } },
                { city: "Monterrey", region: "Nuevo Leon", postal: function () { return digits(randInt(64000, 64999), 5); } },
                { city: "Puebla", region: "Puebla", postal: function () { return digits(randInt(72000, 72999), 5); } },
                { city: "Merida", region: "Yucatan", postal: function () { return digits(randInt(97000, 97300), 5); } },
                { city: "Tijuana", region: "Baja California", postal: function () { return digits(randInt(22000, 22600), 5); } }
            ],
            phone: function () { return "55 " + digits(randInt(0, 9999), 4) + " " + digits(randInt(0, 9999), 4); }
        },
        IE: {
            name: "Ireland",
            firstMale: "Jack,James,Noah,Daniel,Conor,Sean,Adam,Luke,Michael,Oisin,Cian,Liam,Tadhg,Finn,Patrick".split(","),
            firstFemale: "Emily,Grace,Fiadh,Sophie,Ava,Amelia,Ella,Hannah,Saoirse,Chloe,Aoife,Lily,Mia,Emma,Caoimhe".split(","),
            last: "Murphy,Kelly,Sullivan,Walsh,Smith,OBrien,Byrne,Ryan,OConnor,ONeill,Gallagher,Doherty,Doyle,McCarthy,Lynch".split(","),
            streets: "Main,Church,Mill,Castle,Station,Park,Bridge,Harbour,Oak,Cedar,Galway,Cork".split(","),
            streetTypes: "Street,Road,Lane,Avenue,Close,Terrace,Quay".split(","),
            regionLabel: "County",
            postalLabel: "Eircode",
            cities: [
                { city: "Dublin", region: "Dublin", postal: function () { return "D" + digits(randInt(1, 24), 2) + " " + letter() + digits(randInt(0, 9), 1) + letter() + digits(randInt(0, 9), 1); } },
                { city: "Cork", region: "Cork", postal: function () { return "T12 " + letter() + letter() + digits(randInt(0, 99), 2); } },
                { city: "Galway", region: "Galway", postal: function () { return "H91 " + letter() + letter() + digits(randInt(0, 99), 2); } },
                { city: "Limerick", region: "Limerick", postal: function () { return "V94 " + letter() + letter() + digits(randInt(0, 99), 2); } },
                { city: "Waterford", region: "Waterford", postal: function () { return "X91 " + letter() + letter() + digits(randInt(0, 99), 2); } }
            ],
            phone: function () { return "085 " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 9999), 4); }
        },
        SE: {
            name: "Sweden",
            firstMale: "Lars,Anders,Johan,Erik,Karl,Per,Mikael,Oscar,William,Lucas,Elias,Hugo,Axel,Alexander,Viktor".split(","),
            firstFemale: "Anna,Maria,Eva,Karin,Sara,Emma,Alice,Maja,Ella,Olivia,Wilma,Alicia,Lilly,Ebba,Astrid".split(","),
            last: "Andersson,Johansson,Karlsson,Nilsson,Eriksson,Larsson,Olsson,Persson,Svensson,Gustafsson,Pettersson,Jonsson,Jansson,Hansson,Bengtsson".split(","),
            streets: "Storgatan,Kungsgatan,Drottninggatan,Vasagatan,Sveavagen,Strandvagen,Skolgatan,Parkvagen,Lillgatan,Stationsgatan".split(","),
            streetTypes: "gatan,vagen,plan".split(","),
            regionLabel: "County",
            postalLabel: "Postnummer",
            cities: [
                { city: "Stockholm", region: "Stockholm", postal: function () { return "11" + digits(randInt(1, 9), 1) + " " + digits(randInt(0, 99), 2); } },
                { city: "Gothenburg", region: "Vastra Gotaland", postal: function () { return "41" + digits(randInt(1, 9), 1) + " " + digits(randInt(0, 99), 2); } },
                { city: "Malmo", region: "Skane", postal: function () { return "21" + digits(randInt(1, 9), 1) + " " + digits(randInt(0, 99), 2); } },
                { city: "Uppsala", region: "Uppsala", postal: function () { return "75" + digits(randInt(1, 9), 1) + " " + digits(randInt(0, 99), 2); } },
                { city: "Umea", region: "Vasterbotten", postal: function () { return "90" + digits(randInt(1, 9), 1) + " " + digits(randInt(0, 99), 2); } }
            ],
            phone: function () { return "070-" + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2); },
            streetJoin: "already"
        },
        CH: {
            name: "Switzerland",
            firstMale: "Luca,Noah,Leon,Liam,Nico,David,Julian,Jonas,Levin,Elias,Marco,Fabio,Pascal,Simon,Daniel".split(","),
            firstFemale: "Emma,Mia,Lina,Sofia,Ella,Lea,Laura,Anna,Emily,Lena,Chiara,Sarah,Nina,Alina,Julia".split(","),
            last: "Muller,Meier,Schmid,Keller,Weber,Huber,Schneider,Meyer,Steiner,Fischer,Brunner,Baumann,Zimmermann,Moser,Graf".split(","),
            streets: "Bahnhof,Kirch,Schul,Dorf,Haupt,Berg,Seefeld,Limmat,Rue du Rhone,Marktgasse".split(","),
            streetTypes: "strasse,weg,platz,gasse".split(","),
            regionLabel: "Canton",
            postalLabel: "Postal code",
            cities: [
                { city: "Zurich", region: "Zurich", postal: function () { return String(randInt(8000, 8057)); } },
                { city: "Geneva", region: "Geneva", postal: function () { return String(randInt(1200, 1219)); } },
                { city: "Basel", region: "Basel-Stadt", postal: function () { return String(randInt(4000, 4059)); } },
                { city: "Bern", region: "Bern", postal: function () { return String(randInt(3000, 3032)); } },
                { city: "Lausanne", region: "Vaud", postal: function () { return String(randInt(1000, 1018)); } },
                { city: "Lucerne", region: "Lucerne", postal: function () { return String(randInt(6000, 6015)); } }
            ],
            phone: function () { return "079 " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2); },
            streetJoin: "de-suffix"
        },
        NZ: {
            name: "New Zealand",
            firstMale: "Oliver,Jack,Noah,Leo,George,Charlie,William,James,Lucas,Theo,Hunter,Thomas,Mason,Cooper,Carter".split(","),
            firstFemale: "Charlotte,Isla,Olivia,Amelia,Mia,Ava,Lily,Ella,Grace,Sophie,Harper,Willow,Zoe,Ruby,Chloe".split(","),
            last: "Smith,Wilson,Williams,Brown,Taylor,Jones,Walker,Thompson,Wright,White,Clark,Harris,Martin,Anderson,Scott".split(","),
            streets: "Queen,Victoria,High,Church,Lake,Harbour,Beach,Mountain,Karangahape,Cuba,Lambton,Ferry".split(","),
            streetTypes: "Street,Road,Avenue,Drive,Crescent,Place,Way,Terrace".split(","),
            regionLabel: "Region",
            postalLabel: "Postcode",
            cities: [
                { city: "Auckland", region: "Auckland", postal: function () { return String(randInt(1010, 1072)); } },
                { city: "Wellington", region: "Wellington", postal: function () { return String(randInt(6011, 6037)); } },
                { city: "Christchurch", region: "Canterbury", postal: function () { return String(randInt(8011, 8083)); } },
                { city: "Hamilton", region: "Waikato", postal: function () { return String(randInt(3200, 3210)); } },
                { city: "Dunedin", region: "Otago", postal: function () { return String(randInt(9010, 9016)); } },
                { city: "Tauranga", region: "Bay of Plenty", postal: function () { return String(randInt(3110, 3112)); } }
            ],
            phone: function () { return "021 " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 9999), 4); }
        },
        AT: {
            name: "Austria",
            firstMale: "Lukas,Tobias,David,Florian,Alexander,Paul,Sebastian,Maximilian,Jakob,Felix,Michael,Thomas,Andreas,Stefan,Daniel".split(","),
            firstFemale: "Anna,Sarah,Laura,Lena,Hannah,Julia,Lisa,Katharina,Sophie,Emma,Lea,Johanna,Nina,Marie,Elena".split(","),
            last: "Gruber,Huber,Bauer,Wagner,Muller,Pichler,Steiner,Moser,Mayer,Hofer,Berger,Leitner,Winkler,Schmid,Weber".split(","),
            streets: "Haupt,Bahnhof,Kirchen,Schul,Garten,Ring,Mariahilfer,Getreidemarkt,Landstrasse".split(","),
            streetTypes: "strasse,weg,platz,gasse".split(","),
            regionLabel: "State",
            postalLabel: "Postleitzahl",
            cities: [
                { city: "Vienna", region: "Vienna", postal: function () { return "1" + digits(randInt(10, 23), 2) + "0"; } },
                { city: "Graz", region: "Styria", postal: function () { return String(randInt(8010, 8055)); } },
                { city: "Linz", region: "Upper Austria", postal: function () { return String(randInt(4020, 4040)); } },
                { city: "Salzburg", region: "Salzburg", postal: function () { return String(randInt(5020, 5026)); } },
                { city: "Innsbruck", region: "Tyrol", postal: function () { return String(randInt(6020, 6020)); } }
            ],
            phone: function () { return "+43 660 " + digits(randInt(0, 9999999), 7); },
            streetJoin: "de-suffix"
        },
        DK: {
            name: "Denmark",
            firstMale: "William,Noah,Oscar,Lucas,Victor,Malthe,Oliver,Alfred,Carl,Valdemar,Elias,August,Emil,Magnus,Frederik".split(","),
            firstFemale: "Emma,Alma,Clara,Freja,Sofia,Ida,Ella,Karla,Anna,Olivia,Agnes,Laura,Nora,Lily,Maja".split(","),
            last: "Nielsen,Jensen,Hansen,Pedersen,Andersen,Christensen,Larsen,Sorensen,Rasmussen,Jorgensen,Petersen,Madsen,Kristensen,Olsen,Thomsen".split(","),
            streets: "Hovedgaden,Kirkevej,Stationsvej,Skolevej,Osterbrogade,Norrebrogade,Vestergade,Algade,Strandvejen".split(","),
            streetTypes: "gade,vej,alle".split(","),
            regionLabel: "Region",
            postalLabel: "Postnummer",
            cities: [
                { city: "Copenhagen", region: "Capital Region", postal: function () { return String(randInt(1050, 2450)); } },
                { city: "Aarhus", region: "Central Jutland", postal: function () { return String(randInt(8000, 8270)); } },
                { city: "Odense", region: "Southern Denmark", postal: function () { return String(randInt(5000, 5270)); } },
                { city: "Aalborg", region: "North Jutland", postal: function () { return String(randInt(9000, 9220)); } }
            ],
            phone: function () { return digits(randInt(20, 31), 2) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2); },
            streetJoin: "already"
        },
        NO: {
            name: "Norway",
            firstMale: "Jakob,Emil,Noah,Oliver,Filip,William,Lucas,Liam,Henrik,Oskar,Magnus,Elias,Isak,Jonas,Tobias".split(","),
            firstFemale: "Nora,Emma,Olivia,Sara,Sofie,Maja,Ella,Ingrid,Leah,Sofia,Ada,Anna,Frida,Thea,Ida".split(","),
            last: "Hansen,Johansen,Olsen,Larsen,Andersen,Pedersen,Nilsen,Kristiansen,Jensen,Karlsen,Johnsen,Pettersen,Eriksen,Berg,Haugen".split(","),
            streets: "Storgata,Kirkeveien,Parkveien,Industrigata,Solsiden,Bryggen,Karl Johans gate,Majorstuen".split(","),
            streetTypes: "gate,veien,plass".split(","),
            regionLabel: "County",
            postalLabel: "Postnummer",
            cities: [
                { city: "Oslo", region: "Oslo", postal: function () { return digits(randInt(150, 1290), 4); } },
                { city: "Bergen", region: "Vestland", postal: function () { return String(randInt(5003, 5099)); } },
                { city: "Trondheim", region: "Trondelag", postal: function () { return String(randInt(7010, 7049)); } },
                { city: "Stavanger", region: "Rogaland", postal: function () { return String(randInt(4005, 4049)); } },
                { city: "Tromso", region: "Troms", postal: function () { return String(randInt(9006, 9024)); } }
            ],
            phone: function () { return "4" + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 99), 2) + " " + digits(randInt(0, 999), 3); },
            streetJoin: "already"
        },
        FI: {
            name: "Finland",
            firstMale: "Juhani,Olavi,Mikael,Johannes,Onni,Eino,Oliver,Elias,Leo,Vaino,Eetu,Aleksi,Ville,Mikko,Lauri".split(","),
            firstFemale: "Aino,Olivia,Sofia,Emilia,Aada,Eevi,Isla,Helmi,Venla,Ella,Emma,Linnea,Sara,Iida,Kerttu".split(","),
            last: "Korhonen,Virtanen,Makinen,Nieminen,Makela,Hamalainen,Laine,Heikkinen,Koskinen,Jarvinen,Lehtonen,Kinnunen,Heikkila,Salminen,Saarinen".split(","),
            streets: "Keskuskatu,Kirkkokatu,Koulutie,Puistokatu,Satamakatu,Mannerheimintie,Aleksanterinkatu,Hameentie".split(","),
            streetTypes: "katu,tie,kuja".split(","),
            regionLabel: "Region",
            postalLabel: "Postal code",
            cities: [
                { city: "Helsinki", region: "Uusimaa", postal: function () { return "00" + digits(randInt(100, 380), 3); } },
                { city: "Espoo", region: "Uusimaa", postal: function () { return "02" + digits(randInt(100, 280), 3); } },
                { city: "Tampere", region: "Pirkanmaa", postal: function () { return "33" + digits(randInt(100, 200), 3); } },
                { city: "Turku", region: "Southwest Finland", postal: function () { return "20" + digits(randInt(100, 180), 3); } },
                { city: "Oulu", region: "North Ostrobothnia", postal: function () { return "90" + digits(randInt(100, 180), 3); } }
            ],
            phone: function () { return "040 " + digits(randInt(0, 999), 3) + " " + digits(randInt(0, 9999), 4); },
            streetJoin: "already"
        }
    };

    function localeList() {
        return Object.keys(LOCALES).map(function (code) {
            return { code: code, name: LOCALES[code].name };
        }).sort(function (a, b) { return a.name.localeCompare(b.name); });
    }

    function buildStreet(loc) {
        var n = randInt(1, 220);
        var base = pick(loc.streets);
        var typ = pick(loc.streetTypes);
        if (loc.streetJoin === "de-suffix") return n + " " + base + typ;
        if (loc.streetJoin === "already") return n + " " + base;
        if (loc.streetTypes.indexOf("Rue") !== -1 || loc.streetTypes.indexOf("Calle") !== -1 || loc.streetTypes.indexOf("Via") !== -1 || loc.streetTypes.indexOf("Rua") !== -1 || loc.streetTypes.indexOf("ulica") !== -1) {
            return typ + " " + base + " " + n;
        }
        return n + " " + base + " " + typ;
    }

    function buildAddress(code) {
        var loc = LOCALES[code] || LOCALES.US;
        var place = pick(loc.cities);
        return {
            street: buildStreet(loc),
            city: place.city,
            region: place.region,
            regionLabel: loc.regionLabel,
            postal: place.postal(),
            postalLabel: loc.postalLabel,
            country: loc.name,
            countryCode: code,
            formatted: ""
        };
    }

    function slug(s) {
        return String(s).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, ".");
    }

    function buildIdentity(code, gender) {
        var loc = LOCALES[code] || LOCALES.US;
        var g = gender;
        if (!g || g === "random") g = randInt(0, 1) === 0 ? "female" : "male";
        var first = g === "female" ? pick(loc.firstFemale) : pick(loc.firstMale);
        var last = pick(loc.last);
        var year = randInt(new Date().getFullYear() - 75, new Date().getFullYear() - 18);
        var month = digits(randInt(1, 12), 2);
        var day = digits(randInt(1, 28), 2);
        var addr = buildAddress(code);
        var user = slug(first) + "." + slug(last) + digits(randInt(1, 99), 2);
        var email = user + "@" + pick(DOMAINS);
        addr.formatted = addr.street + ", " + addr.city + ", " + addr.region + " " + addr.postal + ", " + addr.country;
        return {
            first: first,
            last: last,
            fullName: first + " " + last,
            gender: g,
            birthdate: year + "-" + month + "-" + day,
            email: email,
            username: user,
            phone: loc.phone(),
            locale: code,
            country: loc.name,
            address: addr
        };
    }

    root.TestDataLocales = {
        LOCALES: LOCALES,
        localeList: localeList,
        buildAddress: buildAddress,
        buildIdentity: buildIdentity,
        randInt: randInt
    };
})(typeof window !== "undefined" ? window : globalThis);
