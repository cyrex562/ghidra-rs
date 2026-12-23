
undefined8 FUN_1400a4330(longlong param_1,ulonglong param_2,uint *param_3,byte *param_4)

{
  uint uVar1;
  bool bVar2;
  char cVar3;
  ulonglong uVar4;
  undefined7 extraout_var;
  byte *pbVar5;
  longlong lVar6;
  byte *pbVar7;
  longlong lVar8;
  ulonglong uVar9;
  
  lVar6 = 0;
  if (1 < param_2) {
    do {
      lVar6 = lVar6 + 1;
      bVar2 = 3 < param_2;
      param_2 = param_2 >> 1;
    } while (bVar2);
  }
  lVar8 = *(longlong *)(*(longlong *)(param_1 + 0x28 + lVar6 * 0x70) + 0x10);
  if (lVar8 != 0) {
    uVar1 = *(uint *)(param_1 + 0x4c + lVar6 * 0x70);
    do {
      if ((*(longlong *)(lVar8 + 0x50) != 0) &&
         (uVar4 = (ulonglong)*(ushort *)(lVar8 + 0x5e), *(ushort *)(lVar8 + 0x5e) != 0)) {
        uVar9 = 0;
        do {
          if (*(short *)(*(longlong *)(lVar8 + 8) + uVar9 * 2) == -2) {
            if (param_4 != (byte *)0x0) {
              pbVar5 = param_4;
              do {
                if ((*(uint *)(pbVar5 + 4) & 0x41000) == 0) goto LAB_1400a4422;
                if ((*(uint *)(pbVar5 + 4) & 0x40000) == 0) {
                  pbVar5 = pbVar5 + 0x10;
                }
                else {
                  pbVar5 = (byte *)(*(longlong *)(pbVar5 + 0x20) + 8);
                }
                pbVar5 = *(byte **)pbVar5;
              } while (pbVar5 != (byte *)0x0);
            }
            pbVar5 = (byte *)0x0;
LAB_1400a4422:
            for (pbVar7 = *(byte **)(*(longlong *)(lVar8 + 0x50) + 8 + uVar9 * 0x20);
                pbVar7 != (byte *)0x0; pbVar7 = *(byte **)(*(longlong *)(pbVar7 + 0x20) + 8)) {
              while( true ) {
                if ((*(uint *)(pbVar7 + 4) & 0x41000) == 0) goto LAB_1400a4471;
                if ((*(uint *)(pbVar7 + 4) & 0x40000) != 0) break;
                pbVar7 = *(byte **)(pbVar7 + 0x10);
                if (pbVar7 == (byte *)0x0) goto LAB_1400a446e;
              }
            }
LAB_1400a446e:
            pbVar7 = (byte *)0x0;
LAB_1400a4471:
            cVar3 = FUN_14007c680((longlong *)0x0,pbVar5,pbVar7,(ulonglong)uVar1);
            if ((int)CONCAT71(extraout_var,cVar3) == 0) {
              *param_3 = uVar1;
              param_3[1] = 0xfffffffe;
              return 1;
            }
            uVar4 = (ulonglong)*(ushort *)(lVar8 + 0x5e);
          }
          uVar9 = uVar9 + 1;
        } while (uVar9 < uVar4);
      }
      lVar8 = *(longlong *)(lVar8 + 0x28);
    } while (lVar8 != 0);
  }
  return 0;
}

