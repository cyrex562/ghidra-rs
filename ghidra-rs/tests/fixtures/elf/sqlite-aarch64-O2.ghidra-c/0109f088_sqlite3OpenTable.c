
void sqlite3OpenTable(long *param_1,undefined4 param_2,int param_3,undefined8 *param_4,int param_5)

{
  undefined4 uVar1;
  short sVar2;
  int iVar3;
  int *piVar4;
  long lVar5;
  undefined1 *puVar6;
  undefined8 uVar7;
  long *plVar8;
  
  plVar8 = (long *)param_1[2];
  if ((param_3 != 1) &&
     (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + (long)param_3 * 0x20 + 8) + 0x11) != '\0')) {
    lockTable(param_1,param_3,*(undefined4 *)(param_4 + 5),param_5 == 0x65,*param_4);
  }
  if (*(char *)(param_4 + 6) < '\0') {
    for (lVar5 = param_4[2]; (lVar5 != 0 && ((*(ushort *)(lVar5 + 99) & 3) != 2));
        lVar5 = *(long *)(lVar5 + 0x28)) {
    }
    iVar3 = (int)plVar8[0x13];
    uVar1 = *(undefined4 *)(lVar5 + 0x58);
    if (iVar3 < *(int *)((long)plVar8 + 0x9c)) {
      puVar6 = (undefined1 *)(plVar8[0x12] + (long)iVar3 * 0x18);
      *(int *)(plVar8 + 0x13) = iVar3 + 1;
      *puVar6 = (char)param_5;
      *(undefined2 *)(puVar6 + 2) = 0;
      *(undefined4 *)(puVar6 + 4) = param_2;
      *(undefined4 *)(puVar6 + 8) = uVar1;
      *(int *)(puVar6 + 0xc) = param_3;
      *(undefined8 *)(puVar6 + 0x10) = 0;
      puVar6[1] = 0;
    }
    else {
      growOp3(plVar8,param_5,param_2,uVar1,param_3);
    }
    plVar8 = (long *)param_1[2];
    piVar4 = (int *)sqlite3KeyInfoOfIndex(param_1,lVar5);
    if (piVar4 != (int *)0x0) {
      if (*(char *)(*plVar8 + 99) == '\0') {
        lVar5 = plVar8[0x12] + (long)(int)plVar8[0x13] * 0x18;
        *(undefined1 *)(lVar5 + -0x17) = 0xf7;
        *(int **)(lVar5 + -8) = piVar4;
      }
      else if ((*(long *)(*plVar8 + 0x2f8) == 0) &&
              (iVar3 = *piVar4, *piVar4 = iVar3 + -1, iVar3 + -1 == 0)) {
        lVar5 = *(long *)(piVar4 + 4);
        if (lVar5 != 0) {
          if (*(long *)(lVar5 + 0x2f8) != 0) {
            measureAllocationSize(lVar5,piVar4);
            return;
          }
          if (piVar4 < *(int **)(lVar5 + 0x1e8)) {
            if (*(int **)(lVar5 + 0x1d8) <= piVar4) {
              uVar7 = *(undefined8 *)(lVar5 + 0x1d0);
              *(int **)(lVar5 + 0x1d0) = piVar4;
              *(undefined8 *)piVar4 = uVar7;
              return;
            }
            if (*(int **)(lVar5 + 0x1e0) <= piVar4) {
              uVar7 = *(undefined8 *)(lVar5 + 0x1c0);
              *(int **)(lVar5 + 0x1c0) = piVar4;
              *(undefined8 *)piVar4 = uVar7;
              return;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)();
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x0109f31c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_01118570)(piVar4);
        return;
      }
    }
  }
  else {
    iVar3 = (int)plVar8[0x13];
    uVar1 = *(undefined4 *)(param_4 + 5);
    sVar2 = *(short *)(param_4 + 7);
    if (iVar3 < *(int *)((long)plVar8 + 0x9c)) {
      puVar6 = (undefined1 *)(plVar8[0x12] + (long)iVar3 * 0x18);
      *(int *)(plVar8 + 0x13) = iVar3 + 1;
      *puVar6 = (char)param_5;
      *(undefined2 *)(puVar6 + 2) = 0;
      *(undefined4 *)(puVar6 + 4) = param_2;
      *(undefined4 *)(puVar6 + 8) = uVar1;
      *(int *)(puVar6 + 0xc) = param_3;
      *(undefined8 *)(puVar6 + 0x10) = 0;
      puVar6[1] = 0;
    }
    else {
      iVar3 = growOp3(plVar8,param_5,param_2,uVar1,param_3);
    }
    if (*(char *)(*plVar8 + 99) == '\0') {
      lVar5 = plVar8[0x12] + (long)iVar3 * 0x18;
      *(undefined1 *)(lVar5 + 1) = 0xfd;
      *(int *)(lVar5 + 0x10) = (int)sVar2;
    }
  }
  return;
}

