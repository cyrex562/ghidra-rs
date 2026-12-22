
undefined8 exprMightBeIndexed2(long param_1,ulong param_2,undefined4 *param_3,long param_4)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  
  iVar2 = 0;
  if (1 < param_2) {
    do {
      param_2 = param_2 >> 1;
      iVar2 = iVar2 + 1;
    } while (param_2 != 1);
  }
  param_1 = (long)iVar2 * 0x70 + param_1;
  lVar6 = *(long *)(*(long *)(param_1 + 0x28) + 0x10);
  if (lVar6 != 0) {
    uVar1 = *(undefined4 *)(param_1 + 0x48);
    do {
      if ((*(long *)(lVar6 + 0x50) != 0) && (*(short *)(lVar6 + 0x5e) != 0)) {
        lVar5 = 0;
LAB_0043e172:
        do {
          if (*(short *)(*(long *)(lVar6 + 8) + lVar5 * 2) == -2) {
            for (lVar3 = *(long *)(*(long *)(lVar6 + 0x50) + (long)(int)lVar5 * 0x18 + 8);
                lVar3 != 0; lVar3 = *(long *)(*(long *)(lVar3 + 0x20) + 8)) {
              while( true ) {
                if ((*(uint *)(lVar3 + 4) & 0x41000) == 0) {
                  if (param_4 != 0) goto LAB_0043e1d0;
                  goto LAB_0043e160;
                }
                if ((*(uint *)(lVar3 + 4) & 0x40000) != 0) break;
                lVar3 = *(long *)(lVar3 + 0x10);
                if (lVar3 == 0) goto LAB_0043e1cb;
              }
            }
LAB_0043e1cb:
            if (param_4 == 0) goto LAB_0043e208;
LAB_0043e1d0:
            lVar4 = param_4;
            do {
              while( true ) {
                if ((*(uint *)(lVar4 + 4) & 0x41000) == 0) {
                  if (lVar3 == 0) goto LAB_0043e160;
                  iVar2 = sqlite3ExprCompare_part_0(0,lVar4,lVar3,uVar1);
                  if (iVar2 == 0) goto LAB_0043e208;
                  lVar5 = lVar5 + 1;
                  if ((int)lVar5 < (int)(uint)*(ushort *)(lVar6 + 0x5e)) goto LAB_0043e172;
                  goto LAB_0043e250;
                }
                if ((*(uint *)(lVar4 + 4) & 0x40000) != 0) break;
                lVar4 = *(long *)(lVar4 + 0x10);
                if (lVar4 == 0) goto LAB_0043e1ff;
              }
              lVar4 = *(long *)(*(long *)(lVar4 + 0x20) + 8);
            } while (lVar4 != 0);
LAB_0043e1ff:
            if (lVar3 == 0) {
LAB_0043e208:
              *param_3 = uVar1;
              param_3[1] = 0xfffffffe;
              return 1;
            }
          }
LAB_0043e160:
          lVar5 = lVar5 + 1;
        } while ((int)lVar5 < (int)(uint)*(ushort *)(lVar6 + 0x5e));
      }
LAB_0043e250:
      lVar6 = *(long *)(lVar6 + 0x28);
    } while (lVar6 != 0);
  }
  return 0;
}

