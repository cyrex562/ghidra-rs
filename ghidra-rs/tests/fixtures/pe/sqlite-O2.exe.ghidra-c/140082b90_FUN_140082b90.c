
undefined8 FUN_140082b90(longlong param_1,uint param_2,longlong param_3,int param_4)

{
  byte bVar1;
  byte bVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  if (0 < (int)param_2) {
    uVar3 = 0;
    do {
      if (*(short *)(*(longlong *)(param_1 + 8) + uVar3 * 2) ==
          *(short *)(*(longlong *)(param_3 + 8) + (longlong)param_4 * 2)) {
        lVar4 = 0;
        do {
          bVar1 = *(byte *)(*(longlong *)(*(longlong *)(param_1 + 0x40) + uVar3 * 8) + lVar4);
          bVar2 = *(byte *)(*(longlong *)(*(longlong *)(param_3 + 0x40) + (longlong)param_4 * 8) +
                           lVar4);
          if (bVar1 == bVar2) {
            if ((ulonglong)bVar1 == 0) {
              return 1;
            }
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[bVar2]) break;
          lVar4 = lVar4 + 1;
        } while( true );
      }
      uVar3 = uVar3 + 1;
    } while (uVar3 != param_2);
  }
  return 0;
}

