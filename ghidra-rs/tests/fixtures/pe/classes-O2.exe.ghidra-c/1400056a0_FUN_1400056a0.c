
bool FUN_1400056a0(void)

{
  longlong lVar1;
  bool bVar2;
  
  lVar1 = FUN_140036100();
  if (lVar1 == 0) {
    bVar2 = false;
  }
  else {
    bVar2 = *(int *)(lVar1 + 8) != 0;
  }
  return bVar2;
}

