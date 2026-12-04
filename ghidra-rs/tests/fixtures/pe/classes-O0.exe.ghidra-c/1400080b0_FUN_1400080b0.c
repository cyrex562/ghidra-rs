
bool FUN_1400080b0(void)

{
  longlong lVar1;
  bool bVar2;
  
  lVar1 = FUN_140038b50();
  if (lVar1 == 0) {
    bVar2 = false;
  }
  else {
    bVar2 = *(int *)(lVar1 + 8) != 0;
  }
  return bVar2;
}

