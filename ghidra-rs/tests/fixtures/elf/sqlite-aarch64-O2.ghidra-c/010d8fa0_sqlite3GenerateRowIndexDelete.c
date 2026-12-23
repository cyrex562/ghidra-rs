
void sqlite3GenerateRowIndexDelete
               (long param_1,long param_2,undefined4 param_3,int param_4,int *param_5,int param_6)

{
  int iVar1;
  ushort uVar2;
  undefined4 uVar3;
  long lVar4;
  undefined4 *puVar5;
  int *piVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  uint local_64;
  
  lVar7 = *(long *)(param_1 + 0x10);
  lVar8 = *(long *)(param_2 + 0x10);
  if (*(char *)(param_2 + 0x30) < '\0') {
    if (lVar8 == 0) {
      return;
    }
    lVar9 = lVar8;
    do {
      if ((*(ushort *)(lVar9 + 99) & 3) == 2) break;
      lVar9 = *(long *)(lVar9 + 0x28);
    } while (lVar9 != 0);
  }
  else {
    lVar9 = 0;
  }
  if (lVar8 != 0) {
    lVar4 = 0;
    uVar3 = 0xffffffff;
    piVar6 = param_5;
    do {
      if (param_5 == (int *)0x0) {
        if (lVar8 != lVar9) goto LAB_010d905c;
      }
      else if ((lVar8 != lVar9) && (*piVar6 != 0)) {
LAB_010d905c:
        if (param_6 != param_4) {
          uVar3 = sqlite3GenerateIndexKey(param_1,lVar8,param_3,0,1,&local_64,lVar4,uVar3);
          iVar1 = *(int *)(lVar7 + 0x98);
          lVar4 = 0x60;
          if ((*(ushort *)(lVar8 + 99) & 8) != 0) {
            lVar4 = 0x5e;
          }
          uVar2 = *(ushort *)(lVar8 + lVar4);
          if (iVar1 < *(int *)(lVar7 + 0x9c)) {
            puVar5 = (undefined4 *)(*(long *)(lVar7 + 0x90) + (long)iVar1 * 0x18);
            *(int *)(lVar7 + 0x98) = iVar1 + 1;
            *puVar5 = 0x8a;
            puVar5[1] = param_4;
            puVar5[2] = uVar3;
            puVar5[3] = (uint)uVar2;
            *(undefined8 *)(puVar5 + 4) = 0;
          }
          else {
            growOp3(lVar7,0x8a,param_4,uVar3);
          }
          if (0 < (int)*(uint *)(lVar7 + 0x98)) {
            *(undefined2 *)(*(long *)(lVar7 + 0x90) + (ulong)*(uint *)(lVar7 + 0x98) * 0x18 + -0x16)
                 = 1;
          }
          if (local_64 != 0) {
            lVar4 = *(long *)(*(long *)(param_1 + 0x10) + 0x18);
            if (*(int *)(lVar4 + 0x44) + *(int *)(lVar4 + 0x48) < 0) {
              resizeResolveLabel();
            }
            else {
              *(undefined4 *)(*(long *)(lVar4 + 0x50) + (long)(int)~local_64 * 4) =
                   *(undefined4 *)(*(long *)(param_1 + 0x10) + 0x98);
            }
          }
          lVar4 = lVar8;
        }
      }
      lVar8 = *(long *)(lVar8 + 0x28);
      param_4 = param_4 + 1;
      piVar6 = piVar6 + 1;
    } while (lVar8 != 0);
  }
  return;
}

