/*
This file contains main() function and serves as
a starting point for all other functions
*/

#define _WINSOCK_DEPRECATED_NO_WARNINGS //для gethostbyname()
#define _CRT_SECURE_NO_WARNINGS
#include <iostream>
#include <iomanip>
#include <WinSock2.h>
#include <bitset>
#include <cstring>
#include <Ws2tcpip.h>

#include "Init.h"
#include "IPHeader.h"
#include "TCPHeader.h"
#include "Examples.h"

int main()
{
	testOne();
}
