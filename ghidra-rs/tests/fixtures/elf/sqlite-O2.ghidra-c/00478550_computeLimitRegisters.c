
void computeLimitRegisters(long *param_1,long param_2,undefined4 param_3)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  short sVar4;
  int iVar5;
  long lVar6;
  short sVar7;
  int iVar8;
  long in_FS_OFFSET;
  int local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(int *)(param_2 + 8) == 0) && (lVar2 = *(long *)(param_2 + 0x60), lVar2 != 0)) {
    lVar6 = param_1[2];
    iVar1 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar1;
    *(int *)(param_2 + 8) = iVar1;
    if (lVar6 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar6 = sqlite3VdbeCreate(param_1);
    }
    uVar3 = *(undefined8 *)(lVar2 + 0x10);
    iVar5 = sqlite3ExprIsInteger(uVar3,&local_44);
    if (iVar5 == 0) {
      if (param_1[2] != 0) {
        sqlite3ExprCode_part_0(param_1,uVar3,iVar1);
      }
      sqlite3VdbeAddOp3(lVar6,0xf,iVar1,0,0);
      sqlite3VdbeAddOp3(lVar6,0x14,iVar1,param_3,0);
    }
    else {
      sqlite3VdbeAddOp3(lVar6,0x46,local_44,iVar1,0);
      if (local_44 == 0) {
        sqlite3VdbeGoto_isra_0(lVar6,param_3);
      }
      else if (-1 < local_44) {
        sVar7 = *(short *)(param_2 + 2);
        sVar4 = sqlite3LogEst((long)local_44);
        if (sVar4 < sVar7) {
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x4000;
          *(short *)(param_2 + 2) = sVar4;
        }
      }
    }
    if (*(long *)(lVar2 + 0x18) != 0) {
      iVar5 = (int)param_1[7] + 1;
      iVar8 = (int)param_1[7] + 2;
      *(int *)(param_2 + 0xc) = iVar5;
      *(int *)(param_1 + 7) = iVar8;
      if (param_1[2] != 0) {
        sqlite3ExprCode_part_0(param_1);
      }
      sqlite3VdbeAddOp3(lVar6,0xf,iVar5,0,0);
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3VdbeAddOp3(lVar6,0x9e,iVar1,iVar8,iVar5);
        return;
      }
      goto LAB_00478750;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_00478750:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

