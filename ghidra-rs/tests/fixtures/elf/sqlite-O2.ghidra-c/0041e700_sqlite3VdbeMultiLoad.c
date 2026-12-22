
void sqlite3VdbeMultiLoad
               (long *param_1,int param_2,char *param_3,undefined8 param_4,undefined8 param_5,
               undefined8 param_6,long param_7)

{
  long lVar1;
  long lVar2;
  char cVar3;
  int iVar4;
  long lVar5;
  ulong uVar6;
  long *plVar7;
  long lVar8;
  ulong uVar9;
  int iVar10;
  int iVar11;
  long in_FS_OFFSET;
  uint local_88;
  long *local_80;
  long local_68 [4];
  undefined8 local_48;
  undefined8 local_40;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  local_80 = &param_7;
  local_88 = 0x18;
  cVar3 = *param_3;
  local_68[3] = param_4;
  local_48 = param_5;
  local_40 = param_6;
  if (cVar3 != '\0') {
    uVar9 = 1;
    iVar11 = param_2;
    do {
      if (cVar3 == 's') {
        if (local_88 < 0x30) {
          uVar6 = (ulong)local_88;
          local_88 = local_88 + 8;
          plVar7 = (long *)((long)local_68 + uVar6);
        }
        else {
          plVar7 = local_80;
          local_80 = local_80 + 1;
        }
        lVar2 = *plVar7;
        iVar4 = (int)param_1[0x13];
        iVar10 = (-(uint)(lVar2 == 0) & 0xffffffd5) + 0x74;
        if (iVar4 < *(int *)((long)param_1 + 0x9c)) {
          *(int *)(param_1 + 0x13) = iVar4 + 1;
          lVar8 = (long)iVar4;
          lVar5 = param_1[0x12];
          *(char *)(lVar5 + lVar8 * 0x18) = (char)iVar10;
          *(undefined2 *)(lVar5 + 2 + lVar8 * 0x18) = 0;
          *(undefined4 *)(lVar5 + 4 + lVar8 * 0x18) = 0;
          *(int *)(lVar5 + 8 + lVar8 * 0x18) = iVar11;
          *(undefined4 *)(lVar5 + 0xc + lVar8 * 0x18) = 0;
          *(undefined8 *)(lVar5 + 0x10 + lVar8 * 0x18) = 0;
          *(undefined1 *)(lVar5 + 1 + lVar8 * 0x18) = 0;
        }
        else {
          iVar4 = growOp3(param_1,iVar10,0,iVar11,0);
        }
        if (*(char *)(*param_1 + 99) != '\0') goto LAB_0041e7e3;
        if (iVar4 < 0) {
          iVar4 = (int)param_1[0x13] + -1;
        }
        vdbeChangeP4Full(param_1,param_1[0x12] + (long)iVar4 * 0x18,lVar2,0);
        cVar3 = param_3[uVar9];
      }
      else {
        if (cVar3 != 'i') goto LAB_0041e8dd;
        if (local_88 < 0x30) {
          uVar6 = (ulong)local_88;
          local_88 = local_88 + 8;
          plVar7 = (long *)((long)local_68 + uVar6);
        }
        else {
          plVar7 = local_80;
          local_80 = local_80 + 1;
        }
        lVar2 = *plVar7;
        iVar4 = (int)param_1[0x13];
        lVar5 = (long)iVar4;
        if (iVar4 < *(int *)((long)param_1 + 0x9c)) {
          *(int *)(param_1 + 0x13) = iVar4 + 1;
          lVar8 = param_1[0x12];
          *(undefined4 *)(lVar8 + 0xc + lVar5 * 0x18) = 0;
          *(undefined8 *)(lVar8 + 0x10 + lVar5 * 0x18) = 0;
          *(undefined4 *)(lVar8 + lVar5 * 0x18) = 0x46;
          *(ulong *)(lVar8 + 4 + lVar5 * 0x18) = CONCAT44(iVar11,(int)lVar2);
        }
        else {
          growOp3(param_1,0x46,(int)lVar2,iVar11,0);
        }
LAB_0041e7e3:
        cVar3 = param_3[uVar9];
      }
      if (cVar3 == '\0') goto LAB_0041e8c8;
      iVar11 = iVar11 + 1;
      uVar9 = uVar9 + 1;
    } while( true );
  }
  uVar9 = 0;
LAB_0041e8ca:
  sqlite3VdbeAddOp3(param_1,0x52,param_2,uVar9,0);
LAB_0041e8dd:
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
LAB_0041e8c8:
  uVar9 = uVar9 & 0xffffffff;
  goto LAB_0041e8ca;
}

