
undefined8 FUN_14001b360(longlong param_1)

{
  byte bVar1;
  longlong lVar2;
  
  lVar2 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar2);
    if (bVar1 == (&DAT_140108914)[lVar2]) {
      if ((ulonglong)bVar1 == 0) {
        return 1;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_140108914)[lVar2]]) {
      lVar2 = 0;
      do {
        bVar1 = *(byte *)(param_1 + lVar2);
        if (bVar1 == "ROWID"[lVar2]) {
          if ((ulonglong)bVar1 == 0) {
            return 1;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"ROWID"[lVar2]]) {
          lVar2 = 0;
          do {
            bVar1 = *(byte *)(param_1 + lVar2);
            if (bVar1 == (&DAT_14010891c)[lVar2]) {
              if ((ulonglong)bVar1 == 0) {
                return 1;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_14010891c)[lVar2]]) {
              return 0;
            }
            lVar2 = lVar2 + 1;
          } while( true );
        }
        lVar2 = lVar2 + 1;
      } while( true );
    }
    lVar2 = lVar2 + 1;
  } while( true );
}

