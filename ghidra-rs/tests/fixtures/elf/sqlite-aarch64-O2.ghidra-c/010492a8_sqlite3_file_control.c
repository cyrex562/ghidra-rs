
undefined4 sqlite3_file_control(long param_1,byte *param_2,int param_3,uint *param_4)

{
  long *plVar1;
  uint uVar2;
  undefined4 uVar3;
  byte bVar4;
  undefined4 uVar5;
  byte *pbVar6;
  byte *pbVar7;
  long *plVar8;
  long lVar9;
  undefined8 *puVar10;
  int iVar11;
  ulong uVar12;
  uint uVar13;
  
  if (param_2 == (byte *)0x0) {
    lVar9 = *(long *)(param_1 + 0x20);
LAB_01049378:
    uVar12 = 0;
LAB_01049384:
    plVar8 = *(long **)(lVar9 + uVar12 * 0x20 + 8);
    if (plVar8 != (long *)0x0) {
      plVar1 = (long *)plVar8[1];
      puVar10 = (undefined8 *)*plVar1;
      plVar1[1] = *plVar8;
      plVar8 = (long *)puVar10[9];
      if (param_3 < 0x1c) {
        if (param_3 == 7) {
          *(long **)param_4 = plVar8;
          return 0;
        }
        if (param_3 == 0x1b) goto LAB_0104946c;
      }
      else {
        if (param_3 == 0x1c) {
          plVar8 = puVar10 + 0x24;
          puVar10 = puVar10 + 10;
          if (*plVar8 != 0) {
            puVar10 = (undefined8 *)(*plVar8 + 0x10);
          }
LAB_0104946c:
          *(undefined8 *)param_4 = *puVar10;
          return 0;
        }
        if (param_3 == 0x23) {
          *param_4 = *(uint *)((long)puVar10 + 0x84);
          return 0;
        }
        if (param_3 == 0x26) {
          uVar2 = *param_4;
          uVar13 = *(int *)((long)plVar1 + 0x34) - (int)plVar1[7];
          if ((int)uVar13 <= (int)(uint)*(byte *)((long)plVar1 + 0x26)) {
            uVar13 = (uint)*(byte *)((long)plVar1 + 0x26);
          }
          *param_4 = uVar13;
          if ((0xff < uVar2) ||
             (*(char *)((long)plVar1 + 0x26) = (char)uVar2, (*(ushort *)(plVar1 + 5) >> 1 & 1) != 0)
             ) {
            return 0;
          }
          uVar13 = *(int *)((long)plVar1 + 0x34) - (int)plVar1[7];
          if ((int)uVar2 <= (int)uVar13) {
            uVar2 = uVar13;
          }
          sqlite3PagerSetPagesize(puVar10,(int *)((long)plVar1 + 0x34),uVar2);
          *(uint *)(plVar1 + 7) = *(int *)((long)plVar1 + 0x34) - (uVar2 & 0xffff);
          return 0;
        }
      }
      uVar3 = *(undefined4 *)(param_1 + 0x288);
      if (*plVar8 == 0) {
        uVar5 = 0xc;
      }
      else {
        uVar5 = (**(code **)(*plVar8 + 0x50))(plVar8,param_3,param_4);
      }
      *(undefined4 *)(param_1 + 0x288) = uVar3;
      return uVar5;
    }
  }
  else {
    uVar12 = (ulong)(*(int *)(param_1 + 0x28) - 1);
    if (0 < *(int *)(param_1 + 0x28)) {
      lVar9 = *(long *)(param_1 + 0x20);
      puVar10 = (undefined8 *)(lVar9 + uVar12 * 0x20);
      do {
        pbVar6 = (byte *)*puVar10;
        iVar11 = (int)uVar12;
        if (pbVar6 != (byte *)0x0) {
          pbVar7 = param_2;
          do {
            bVar4 = *pbVar6;
            if (bVar4 == *pbVar7) {
              if (bVar4 == 0) {
                if (iVar11 < 0) {
                  return 1;
                }
                goto LAB_01049384;
              }
            }
            else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar7]) break;
            pbVar6 = pbVar6 + 1;
            pbVar7 = pbVar7 + 1;
          } while( true );
        }
        if (iVar11 == 0) {
          pbVar6 = &DAT_01002ed9;
          pbVar7 = param_2;
          do {
            bVar4 = *pbVar6;
            if (bVar4 == *pbVar7) {
              if (bVar4 == 0) goto LAB_01049378;
            }
            else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar7]) break;
            pbVar6 = pbVar6 + 1;
            pbVar7 = pbVar7 + 1;
          } while( true );
        }
        uVar12 = (ulong)(iVar11 - 1);
        puVar10 = puVar10 + -4;
        if (iVar11 < 1) {
          return 1;
        }
      } while( true );
    }
  }
  return 1;
}

