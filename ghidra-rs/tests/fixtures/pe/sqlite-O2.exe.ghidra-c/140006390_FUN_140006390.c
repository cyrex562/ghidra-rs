
int FUN_140006390(longlong param_1,longlong param_2)

{
  byte bVar1;
  longlong lVar2;
  
  if (param_1 == 0) {
    return -(uint)(param_2 != 0);
  }
  if (param_2 == 0) {
    return 1;
  }
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar2);
    if (bVar1 == *(byte *)(param_2 + lVar2)) {
      if ((ulonglong)bVar1 == 0) {
        return 0;
      }
    }
    else if ((uint)(byte)(&DAT_1400fd2b0)[bVar1] -
             (uint)(byte)(&DAT_1400fd2b0)[*(byte *)(param_2 + lVar2)] != 0) {
      return (uint)(byte)(&DAT_1400fd2b0)[bVar1] -
             (uint)(byte)(&DAT_1400fd2b0)[*(byte *)(param_2 + lVar2)];
    }
    lVar2 = lVar2 + 1;
  } while( true );
}

