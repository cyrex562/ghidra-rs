
uint FUN_1400bfb00(byte *param_1)

{
  byte bVar1;
  longlong lVar2;
  uint local_c;
  
  lVar2 = 0;
  do {
    bVar1 = param_1[lVar2];
    if (bVar1 == (&DAT_1401045f4)[lVar2]) {
      if ((ulonglong)bVar1 == 0) {
        return 0;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_1401045f4)[lVar2]]) {
      lVar2 = 0;
      do {
        bVar1 = param_1[lVar2];
        if (bVar1 == (&DAT_140106767)[lVar2]) {
          if ((ulonglong)bVar1 == 0) {
            return 1;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)(&DAT_140106767)[lVar2]]) {
          lVar2 = 0;
          do {
            bVar1 = param_1[lVar2];
            if (bVar1 == "incremental"[lVar2]) {
              if ((ulonglong)bVar1 == 0) {
                return 2;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"incremental"[lVar2]]) {
              local_c = 0;
              FUN_14004f7b0(param_1,&local_c);
              if (local_c < 3) {
                return local_c & 0xff;
              }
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

