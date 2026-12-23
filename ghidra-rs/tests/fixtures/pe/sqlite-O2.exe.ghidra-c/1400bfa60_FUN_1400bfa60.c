
undefined8 FUN_1400bfa60(longlong param_1)

{
  byte bVar1;
  longlong lVar2;
  
  if (param_1 == 0) {
    return 0xffffffff;
  }
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar2);
    if (bVar1 == "exclusive"[lVar2]) {
      if ((ulonglong)bVar1 == 0) {
        return 1;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"exclusive"[lVar2]]) {
      lVar2 = 0;
      do {
        bVar1 = *(byte *)(param_1 + lVar2);
        if (bVar1 == "normal"[lVar2]) {
          if ((ulonglong)bVar1 == 0) {
            return 0;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"normal"[lVar2]]) {
          return 0xffffffff;
        }
        lVar2 = lVar2 + 1;
      } while( true );
    }
    lVar2 = lVar2 + 1;
  } while( true );
}

