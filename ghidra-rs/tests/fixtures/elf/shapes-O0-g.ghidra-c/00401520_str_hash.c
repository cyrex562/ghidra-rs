
int str_hash(char *s)

{
  char *s_local;
  uint h;
  
  h = 0x1505;
  for (s_local = s; *s_local != '\0'; s_local = s_local + 1) {
    h = (uint)(byte)*s_local + h * 0x21;
  }
  return h & 0x7fffffff;
}

