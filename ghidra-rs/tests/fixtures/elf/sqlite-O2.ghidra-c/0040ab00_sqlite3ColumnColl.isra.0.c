
char * sqlite3ColumnColl_isra_0(char *param_1,ulong param_2)

{
  if ((param_2 & 0x200) == 0) {
    return (char *)0x0;
  }
  for (; *param_1 != '\0'; param_1 = param_1 + 1) {
  }
  if ((param_2 & 4) != 0) {
    do {
      param_1 = param_1 + 1;
    } while (*param_1 != '\0');
  }
  return param_1 + 1;
}

