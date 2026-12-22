
undefined8 convertCompoundSelectToSubquery(undefined8 *param_1,char *param_2)

{
  uint uVar1;
  int *piVar2;
  undefined8 uVar3;
  char *pcVar4;
  long *plVar5;
  undefined8 *puVar6;
  long lVar7;
  undefined8 uVar8;
  int iVar9;
  long in_FS_OFFSET;
  undefined1 local_48 [16];
  undefined8 local_38;
  undefined4 local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(long *)(param_2 + 0x50) != 0) && (piVar2 = *(int **)(param_2 + 0x48), piVar2 != (int *)0x0)
     ) {
    pcVar4 = param_2;
    do {
      if ((*pcVar4 != -0x7a) && (*pcVar4 != -0x77)) {
        if ((short)piVar2[7] == 0) {
          iVar9 = *piVar2 + -1;
          if (-1 < iVar9) {
            plVar5 = (long *)(piVar2 + (long)*piVar2 * 6 + -4);
            goto LAB_00434e50;
          }
        }
        break;
      }
      pcVar4 = *(char **)(pcVar4 + 0x50);
    } while (pcVar4 != (char *)0x0);
  }
  goto LAB_00434fc0;
  while( true ) {
    iVar9 = iVar9 + -1;
    plVar5 = plVar5 + -3;
    if (iVar9 == -1) break;
LAB_00434e50:
    if ((*(byte *)(*plVar5 + 5) & 1) != 0) {
      param_1 = (undefined8 *)*param_1;
      uVar8 = *param_1;
      puVar6 = (undefined8 *)sqlite3DbMallocZero(uVar8,0x80);
      if (puVar6 != (undefined8 *)0x0) {
        local_48 = (undefined1  [16])0x0;
        lVar7 = sqlite3SrcListAppendFromTerm(param_1,0,0,0,local_48,puVar6,0,0);
        if (lVar7 != 0) {
          local_38 = 0;
          uVar3 = *(undefined8 *)(param_2 + 8);
          *puVar6 = *(undefined8 *)param_2;
          puVar6[1] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x18);
          local_30 = 0;
          puVar6[2] = *(undefined8 *)(param_2 + 0x10);
          puVar6[3] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x28);
          puVar6[4] = *(undefined8 *)(param_2 + 0x20);
          puVar6[5] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x38);
          puVar6[6] = *(undefined8 *)(param_2 + 0x30);
          puVar6[7] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x48);
          puVar6[8] = *(undefined8 *)(param_2 + 0x40);
          puVar6[9] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x58);
          puVar6[10] = *(undefined8 *)(param_2 + 0x50);
          puVar6[0xb] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x68);
          puVar6[0xc] = *(undefined8 *)(param_2 + 0x60);
          puVar6[0xd] = uVar3;
          uVar3 = *(undefined8 *)(param_2 + 0x78);
          puVar6[0xe] = *(undefined8 *)(param_2 + 0x70);
          puVar6[0xf] = uVar3;
          *(long *)(param_2 + 0x28) = lVar7;
          uVar8 = sqlite3ExprAlloc(uVar8,0xb3,&local_38,0);
          uVar8 = sqlite3ExprListAppendNew(*param_1,uVar8);
          *(undefined8 *)(param_2 + 0x20) = uVar8;
          *param_2 = -0x77;
          param_2[0x30] = '\0';
          param_2[0x31] = '\0';
          param_2[0x32] = '\0';
          param_2[0x33] = '\0';
          param_2[0x34] = '\0';
          param_2[0x35] = '\0';
          param_2[0x36] = '\0';
          param_2[0x37] = '\0';
          *(undefined1 (*) [16])(puVar6 + 7) = (undefined1  [16])0x0;
          uVar1 = *(uint *)(param_2 + 4);
          puVar6[9] = 0;
          *(undefined1 (*) [16])(param_2 + 0x50) = (undefined1  [16])0x0;
          param_2[0x68] = '\0';
          param_2[0x69] = '\0';
          param_2[0x6a] = '\0';
          param_2[0x6b] = '\0';
          param_2[0x6c] = '\0';
          param_2[0x6d] = '\0';
          param_2[0x6e] = '\0';
          param_2[0x6f] = '\0';
          *(uint *)(param_2 + 4) = uVar1 & 0xfffffeff | 0x10000;
          lVar7 = puVar6[10];
          param_2[0x78] = '\0';
          param_2[0x79] = '\0';
          param_2[0x7a] = '\0';
          param_2[0x7b] = '\0';
          param_2[0x7c] = '\0';
          param_2[0x7d] = '\0';
          param_2[0x7e] = '\0';
          param_2[0x7f] = '\0';
          *(undefined8 **)(lVar7 + 0x58) = puVar6;
          puVar6[0xc] = 0;
          break;
        }
      }
      uVar8 = 2;
      goto LAB_00434fc2;
    }
  }
LAB_00434fc0:
  uVar8 = 0;
LAB_00434fc2:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar8;
}

