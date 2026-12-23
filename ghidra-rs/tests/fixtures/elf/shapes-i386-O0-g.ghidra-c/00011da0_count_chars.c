
/* WARNING: Unknown calling convention */

int count_chars(char *s,char c)

{
  int n;
  
  n = 0;
  for (; *s != '\0'; s = s + 1) {
    if (*s == c) {
      n = n + 1;
    }
  }
  return n;
}

