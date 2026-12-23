
bool FUN_1400bf500(longlong param_1,longlong param_2)

{
  byte bVar1;
  short sVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  ulonglong uVar6;
  longlong lVar7;
  bool bVar8;
  
  bVar8 = false;
  if (((*(short *)(param_1 + 0x5e) == *(short *)(param_2 + 0x5e)) &&
      (*(short *)(param_1 + 0x60) == *(short *)(param_2 + 0x60))) &&
     (*(char *)(param_1 + 0x62) == *(char *)(param_2 + 0x62))) {
    if (*(short *)(param_1 + 0x5e) != 0) {
      uVar6 = 0;
      do {
        sVar2 = *(short *)(*(longlong *)(param_2 + 8) + uVar6 * 2);
        if (sVar2 != *(short *)(*(longlong *)(param_1 + 8) + uVar6 * 2)) {
          return false;
        }
        if ((sVar2 == -2) &&
           (cVar5 = FUN_14007c680((longlong *)0x0,
                                  *(byte **)(*(longlong *)(param_2 + 0x50) + 8 + uVar6 * 0x20),
                                  *(byte **)(*(longlong *)(param_1 + 0x50) + 8 + uVar6 * 0x20),
                                  0xffffffff), (int)CONCAT71(extraout_var,cVar5) != 0)) {
          return false;
        }
        if (*(char *)(*(longlong *)(param_2 + 0x38) + uVar6) !=
            *(char *)(*(longlong *)(param_1 + 0x38) + uVar6)) {
          return false;
        }
        lVar3 = *(longlong *)(*(longlong *)(param_2 + 0x40) + uVar6 * 8);
        lVar4 = *(longlong *)(*(longlong *)(param_1 + 0x40) + uVar6 * 8);
        if (lVar3 != 0) {
          if (lVar4 == 0) {
            return false;
          }
          lVar7 = 0;
          do {
            bVar1 = *(byte *)(lVar3 + lVar7);
            if (bVar1 == *(byte *)(lVar4 + lVar7)) {
              if ((ulonglong)bVar1 == 0) goto LAB_1400bf61a;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar4 + lVar7)]) {
              return false;
            }
            lVar7 = lVar7 + 1;
          } while( true );
        }
        if (lVar4 != 0) {
          return false;
        }
LAB_1400bf61a:
        uVar6 = uVar6 + 1;
      } while (uVar6 < *(ushort *)(param_2 + 0x5e));
    }
    cVar5 = FUN_14007c680((longlong *)0x0,*(byte **)(param_2 + 0x48),*(byte **)(param_1 + 0x48),
                          0xffffffff);
    bVar8 = (int)CONCAT71(extraout_var_00,cVar5) == 0;
  }
  return bVar8;
}

