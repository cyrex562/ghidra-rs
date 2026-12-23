
void sqlite3VdbeMultiLoad(long *param_1,int param_2,long param_3)

{
  uint uVar1;
  char cVar2;
  uint uVar3;
  int iVar4;
  long *plVar5;
  undefined1 *puVar6;
  undefined4 *puVar7;
  int iVar8;
  ulong uVar9;
  long lVar10;
  undefined1 uVar11;
  long alStack_488 [128];
  long *plVar12;
  
  uVar9 = 0;
  uVar3 = 0xffffffd8;
  plVar12 = (long *)register0x00000008;
  do {
    while( true ) {
      cVar2 = *(char *)(param_3 + uVar9);
      iVar8 = (int)uVar9;
      if (cVar2 == 'i') break;
      if (cVar2 != 's') {
        if (cVar2 == '\0') {
          iVar4 = (int)param_1[0x13];
          if (iVar4 < *(int *)((long)param_1 + 0x9c)) {
            puVar7 = (undefined4 *)(param_1[0x12] + (long)iVar4 * 0x18);
            *(int *)(param_1 + 0x13) = iVar4 + 1;
            *puVar7 = 0x52;
            puVar7[1] = param_2;
            puVar7[2] = iVar8;
            puVar7[3] = 0;
            *(undefined8 *)(puVar7 + 4) = 0;
          }
          else {
            growOp3(param_1,0x52,param_2,uVar9 & 0xffffffff,0);
          }
        }
        return;
      }
      uVar1 = uVar3;
      if (((int)uVar3 < 0) && (uVar1 = uVar3 + 8, uVar3 < 0xfffffff9)) {
        plVar5 = (long *)((long)alStack_488 + (long)(int)uVar3 + 0x400);
        uVar3 = uVar1;
      }
      else {
        plVar5 = plVar12;
        plVar12 = plVar12 + 1;
        uVar3 = uVar1;
      }
      lVar10 = *plVar5;
      iVar4 = (int)param_1[0x13];
      uVar11 = 0x49;
      if (lVar10 != 0) {
        uVar11 = 0x74;
      }
      if (iVar4 < *(int *)((long)param_1 + 0x9c)) {
        puVar6 = (undefined1 *)(param_1[0x12] + (long)iVar4 * 0x18);
        *(int *)(param_1 + 0x13) = iVar4 + 1;
        *puVar6 = uVar11;
        *(undefined2 *)(puVar6 + 2) = 0;
        *(undefined4 *)(puVar6 + 4) = 0;
        *(int *)(puVar6 + 8) = param_2 + iVar8;
        *(undefined4 *)(puVar6 + 0xc) = 0;
        *(undefined8 *)(puVar6 + 0x10) = 0;
        puVar6[1] = 0;
      }
      else {
        iVar4 = growOp3(param_1,uVar11,0,param_2 + iVar8,0);
      }
      if (*(char *)(*param_1 + 99) == '\0') {
        if (iVar4 < 0) {
          iVar4 = (int)param_1[0x13] + -1;
        }
        vdbeChangeP4Full(param_1,param_1[0x12] + (long)iVar4 * 0x18,lVar10,0);
        uVar9 = uVar9 + 1;
      }
      else {
LAB_010e4048:
        uVar9 = uVar9 + 1;
      }
    }
    uVar1 = uVar3;
    if (((int)uVar3 < 0) && (uVar1 = uVar3 + 8, uVar3 < 0xfffffff9)) {
      plVar5 = (long *)((long)alStack_488 + (long)(int)uVar3 + 0x400);
      uVar3 = uVar1;
    }
    else {
      plVar5 = plVar12;
      plVar12 = plVar12 + 1;
      uVar3 = uVar1;
    }
    iVar4 = (int)param_1[0x13];
    lVar10 = *plVar5;
    if (iVar4 < *(int *)((long)param_1 + 0x9c)) {
      puVar7 = (undefined4 *)(param_1[0x12] + (long)iVar4 * 0x18);
      *(int *)(param_1 + 0x13) = iVar4 + 1;
      *puVar7 = 0x46;
      puVar7[1] = (int)lVar10;
      puVar7[2] = param_2 + iVar8;
      puVar7[3] = 0;
      *(undefined8 *)(puVar7 + 4) = 0;
      goto LAB_010e4048;
    }
    growOp3(param_1,0x46,(int)lVar10,param_2 + iVar8,0);
    uVar9 = uVar9 + 1;
  } while( true );
}

