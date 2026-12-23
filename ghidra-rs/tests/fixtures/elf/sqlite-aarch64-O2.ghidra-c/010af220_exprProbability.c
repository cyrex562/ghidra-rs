
int exprProbability(char *param_1)

{
  usize uVar1;
  uint uVar2;
  c_char *s;
  double local_8;
  
  if (*param_1 == -0x68) {
    s = *(c_char **)(param_1 + 8);
    if (s == (c_char *)0x0) {
      uVar2 = 0;
    }
    else {
      uVar1 = strlen(s);
      uVar2 = (uint)uVar1 & 0x3fffffff;
    }
    sqlite3AtoF(s,&local_8,uVar2,1);
    if (local_8 <= 1.0) {
      return (int)(local_8 * 134217728.0);
    }
  }
  return -1;
}

