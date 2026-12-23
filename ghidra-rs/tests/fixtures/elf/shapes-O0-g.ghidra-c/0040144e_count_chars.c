
int count_chars(char *s,char c)

{
  char c_local;
  char *s_local;
  int n;
  
  n = 0;
  for (s_local = s; *s_local != '\0'; s_local = s_local + 1) {
    if (c == *s_local) {
      n = n + 1;
    }
  }
  return n;
}

