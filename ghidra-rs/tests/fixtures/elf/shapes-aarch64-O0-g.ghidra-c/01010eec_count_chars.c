
int count_chars(char *s,char c)

{
  int local_10;
  char *local_8;
  
                    /* Unresolved local var: int n@[???] */
  local_10 = 0;
  for (local_8 = s; *local_8 != '\0'; local_8 = local_8 + 1) {
    if (*local_8 == c) {
      local_10 = local_10 + 1;
    }
  }
  return local_10;
}

