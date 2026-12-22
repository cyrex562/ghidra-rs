
long count_chars(byte *param_1,uint param_2)

{
  byte bVar1;
  int iVar2;
  
  iVar2 = 0;
  bVar1 = *param_1;
  while (bVar1 != 0) {
    param_1 = param_1 + 1;
    iVar2 = iVar2 + (uint)(bVar1 == param_2);
    bVar1 = *param_1;
  }
  return (long)iVar2;
}

