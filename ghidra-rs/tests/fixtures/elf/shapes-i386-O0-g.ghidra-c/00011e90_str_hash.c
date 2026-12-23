
/* WARNING: Unknown calling convention */

int str_hash(char *s)

{
  uint h;
  
  h = 0x1505;
  for (; *s != '\0'; s = s + 1) {
    h = h * 0x21 + (uint)(byte)*s;
  }
  return h & 0x7fffffff;
}

