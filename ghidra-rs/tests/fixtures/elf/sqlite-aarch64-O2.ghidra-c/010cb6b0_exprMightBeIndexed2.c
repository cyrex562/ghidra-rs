
undefined8 exprMightBeIndexed2(long param_1,ulong param_2,undefined4 *param_3,long param_4)

{
  bool bVar1;
  undefined4 uVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  ushort uVar6;
  long lVar7;
  ulong uVar8;
  
  if (param_2 < 2) {
    lVar7 = 0;
  }
  else {
    lVar7 = 0;
    do {
      lVar7 = lVar7 + 1;
      bVar1 = 3 < param_2;
      param_2 = param_2 >> 1;
    } while (bVar1);
  }
  param_1 = param_1 + lVar7 * 0x70;
  lVar7 = *(long *)(*(long *)(param_1 + 0x28) + 0x10);
  if (lVar7 != 0) {
    uVar2 = *(undefined4 *)(param_1 + 0x48);
    do {
      if ((*(long *)(lVar7 + 0x50) != 0) && (uVar6 = *(ushort *)(lVar7 + 0x5e), uVar6 != 0)) {
        uVar8 = 0;
        do {
          if (*(short *)(*(long *)(lVar7 + 8) + uVar8 * 2) == -2) {
            if (param_4 == 0) {
              lVar4 = 0;
            }
            else {
              lVar4 = param_4;
              do {
                while( true ) {
                  if ((*(uint *)(lVar4 + 4) & 0x41000) == 0) goto LAB_010cb7ac;
                  if ((*(uint *)(lVar4 + 4) >> 0x12 & 1) == 0) break;
                  lVar4 = *(long *)(*(long *)(lVar4 + 0x20) + 8);
                  if (lVar4 == 0) goto LAB_010cb7ac;
                }
                lVar4 = *(long *)(lVar4 + 0x10);
              } while (lVar4 != 0);
            }
LAB_010cb7ac:
            for (lVar5 = *(long *)(*(long *)(lVar7 + 0x50) + uVar8 * 0x18 + 8); lVar5 != 0;
                lVar5 = *(long *)(lVar5 + 0x10)) {
              while( true ) {
                if ((*(uint *)(lVar5 + 4) & 0x41000) == 0) goto LAB_010cb73c;
                if ((*(uint *)(lVar5 + 4) >> 0x12 & 1) == 0) break;
                lVar5 = *(long *)(*(long *)(lVar5 + 0x20) + 8);
                if (lVar5 == 0) goto LAB_010cb73c;
              }
            }
LAB_010cb73c:
            iVar3 = sqlite3ExprCompare(0,lVar4,lVar5,uVar2);
            if (iVar3 == 0) {
              *param_3 = uVar2;
              param_3[1] = 0xfffffffe;
              return 1;
            }
            uVar6 = *(ushort *)(lVar7 + 0x5e);
          }
          uVar8 = uVar8 + 1;
        } while (uVar8 < uVar6);
      }
      lVar7 = *(long *)(lVar7 + 0x28);
    } while (lVar7 != 0);
  }
  return 0;
}

