CC = gcc
CFLAGS = -Wall -Wextra -Og -g -pedantic

all: test_calc

calc: calc.c calc.h
	$(CC) $(CFLAGS) -c calc.c

test_calc: test_calc.c calc
	$(CC) -I./unity/src -o test_calc test_calc.c calc.o unity/src/unity.c

test: test_calc
	./test_calc