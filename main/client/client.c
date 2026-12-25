#include <stdio.h>
#include <stdlib.h>
#include "../../src/client/client.h"
#include "../../src/protocol/files/webpage_proxy.h"

#define PINK "\033[95m"
#define LIGHT_PINK "\x1b[38;5;225m"
#define YELLOW "\033[93m"
#define GREY "\033[37m"
#define RESET "\033[0m"

/// @brief Print usage
/// @param prog: argv[0]
static void usage(const char *prog) {
#ifdef _WIN32
	SetConsoleOutputCP(65001);
#endif

    printf("%s", LIGHT_PINK
"                                                  -==.\n"
"                                                   ====-\n"
"                                                   ==-====                               --==:\n"
"                                                   ==+=--===                       .==========:      -\n"
"                                                   -=#*-=-===                    =====-------==    -==\n"
"                                                    ==#+=+=-====--             =*#===--==+++==+. -===\n"
"                                                    ==#*=+*-+=##==@@@=:      =%%#*=+++++++*++=*%%======\n"
"                                 :-=-               ===#***+*=%@%%#**%%@@@@   @%%*+++=+==*++++++#==--===\n"
"                                   =--===            #=#++*#+=--===++*++@@=@@***+**%%@%@*+=+*===*=+#\n"
"                              ---: .-=---====        %%*#***#=-+=+=*#++++*+=####%%@@#%%:-@%%%%**+=+#=+#=          :-===-\n"
"                             ========--===-==%@=:     @+#+#*-+=+++++=+**==*#---::.     :=*#*==+=#*+- =======+#*==-=\n"
"                               =#@#+---::-=====+@%%+==:@%%#*%%*==+=++**++*+--==========--:.==#*++*##-+==+=+####=---=-\n"
"                                ---@@@*-:-+-----==%%+-=@%%##*=+=+-++=++#*==:-----====-.--===#**#+===++#***=======\n"
"                                  ==--*%%%%=-*==-=++==*+..*%%##=-==-*==-===-++-=++-=---=-==--=%%*+==*==**#====..::.\n"
"                                    ===:=*#***==+*#***%%.-=@%%#===+--=====-+=*-==*=-::=-=---##+=*#-=++===#*#*====------.\n"
"                                      ====:=*##*+====*#%%=:-%%%==-++=+**==*-==+===-----=-=*#+*#++*####**=--:::::====\n"
"                                        ====:==%%+.:####%%@*:::%#+++++=+*++#+*+-+==-==+-==+%%###*##=================\n"
"                                          ====:===::--=*#@@#%@%%*****%%+*=+++-+=--===+=+=##*#=====--=--=:-=+-===.\n"
"                                            .:==-====--::::--=--====*@@%%%%#==++#%%%%%%###*====+++=+*+==*#+*==\n"
"                                    ----==--.  ... ===========:=:--:======%%#+=====-----=+#%%%%*=+*==+%%%%#*\n"
"                                 ========-:  .::... -*=:=------=-:=--::--==+=+-:-===-=-----:-=%%@@@%%@@\n"
"                                ====::.:======-=-:-:. =+=--:-------+--===-.=====---=-:====-==---::..-=====--\n"
"                               ===-::==------==-+***=--.-===-+=========\n"
"                              -===============-:::..:...  :--=====\n"
"                                    :--::---..:::::-:-=:::.                    =========:--====:=-===--:::--=======-\n"
"                                           .-------::: .                          =====-==========:::---------\n"
"                                                                                      .:--::      .::\n"
    RESET);
	
    printf(LIGHT_PINK "\n\n"
"							 ██╗      ██████╗  ██████╗██╗   ██╗███████╗\n"
"							 ██║     ██╔═══██╗██╔════╝██║   ██║██╔════╝\n"
"							 ██║     ██║   ██║██║     ██║   ██║███████╗\n"
"							 ██║     ██║   ██║██║     ██║   ██║╚════██║\n"
"							 ███████╗╚██████╔╝╚██████╗╚██████╔╝███████║\n"
"							 ╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚══════╝\n"
    RESET);

	printf(YELLOW
"\n\n								a terminal based chat-room:\n\n"
RESET);

	fprintf(stderr, PINK "					- usage: %s <host> <username> [port]\n" RESET, prog);
	fprintf(stderr, GREY "						- host: server IP address\n" RESET);
	fprintf(stderr, GREY "						- username: desired username\n" RESET);
	fprintf(stderr, GREY "						- port: server port (default: %d)\n\n" RESET, SERVER_DEFAULT_PORT);

	fprintf(stderr, PINK "					- chat commands:\n" RESET);
	fprintf(stderr, GREY "						- rename username: /rename <new_name>\n" RESET);
	fprintf(stderr, GREY "						- list current clients in port: /users\n" RESET);
	fprintf(stderr, GREY "						- reply to message: /reply <msg_id> <reply_msg>\n" RESET);
	fprintf(stderr, GREY "						- share a file with a temporary download link (expires in 10 minutes): /upload <path/to/file>\n" RESET);
	fprintf(stderr, GREY "						- leave current chat: /quit\n\n" RESET);

	fprintf(stderr, PINK "					- chat formatting:\n" RESET);
	fprintf(stderr, GREY "						- * = italic\n" RESET);
	fprintf(stderr, GREY "						- ** = bold\n" RESET);
	fprintf(stderr, GREY "						- __ = underline\n" RESET);
	fprintf(stderr, GREY "						- ~~ = strikethrough\n" RESET);
}

/// @brief Run
int main(int argc, char **argv) {
	if (argc < 3) {
		usage(argv[0]);
		return 1;
	}

	const char *host = argv[1];
	const char *username = argv[2];
	uint16_t port = SERVER_DEFAULT_PORT;

	if (argc > 3)
	{
		char *end;
		long parsed = strtol(argv[3], &end, 10);

		if (*end != '\0' || parsed < 1 || parsed > 65535)
		{
			fprintf(stderr, "[client]: invalid port: %s\n", argv[3]);
			return 1;
		}

		port = (uint16_t)parsed;
	}

	const char *psk = getenv("LOCUS_PSK");
	if (!psk || psk[0] == '\0')
	{
		fprintf(stderr, "[client]: LOCUS_PSK must be set to the shared handshake secret\n");
		return 1;
	}

	client_state_t c;
	if (client_connect(&c, host, port, username,
				(const uint8_t *)psk, strlen(psk)) != MSG_OK)
		return 1;

	if (!webpage_proxy_init())
	{
		fprintf(stderr, "[client]: failed to initialize webpage proxy\n");
		client_disconnect(&c);
		return 1;
	}

	client_run(&c);

	webpage_proxy_free();
	client_disconnect(&c);

	return 0;
}
