
int fact(int n)

{
  int iVar1;
  int n_local;
  
  if (n < 2) {
    iVar1 = 1;
  }
  else {
    iVar1 = fact(n + -1);
    iVar1 = iVar1 * n;
  }
  return iVar1;
}

