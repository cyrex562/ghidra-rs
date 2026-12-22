
undefined8 walIndexTryHdr(long param_1,undefined4 *param_2)

{
  long *plVar1;
  int iVar2;
  int iVar3;
  int *piVar4;
  int *piVar5;
  undefined8 uVar6;
  long in_FS_OFFSET;
  undefined8 local_88;
  undefined8 uStack_80;
  long local_78;
  long lStack_70;
  long local_68;
  undefined8 uStack_60;
  long local_58;
  long lStack_50;
  long local_48;
  long lStack_40;
  long local_38;
  long lStack_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  plVar1 = (long *)**(long **)(param_1 + 0x30);
  local_88 = *plVar1;
  uStack_80 = plVar1[1];
  local_78 = plVar1[2];
  lStack_70 = plVar1[3];
  local_68 = plVar1[4];
  uStack_60 = plVar1[5];
  if (*(char *)(param_1 + 0x3f) != '\x02') {
    (**(code **)(**(long **)(param_1 + 8) + 0x78))();
  }
  local_58 = plVar1[6];
  lStack_50 = plVar1[7];
  local_48 = plVar1[8];
  lStack_40 = plVar1[9];
  local_38 = plVar1[10];
  lStack_30 = plVar1[0xb];
  if (((local_58 == local_88 && lStack_50 == uStack_80) &&
      (local_78 == local_48 && lStack_70 == lStack_40)) &&
     (local_68 == local_38 && uStack_60 == lStack_30)) {
    uVar6 = 0;
    if (uStack_80._4_1_ != '\0') {
      iVar2 = 0;
      iVar3 = 0;
      piVar4 = (int *)&local_88;
      do {
        piVar5 = piVar4 + 2;
        iVar3 = iVar3 + *piVar4 + iVar2;
        iVar2 = iVar2 + piVar4[1] + iVar3;
        piVar4 = piVar5;
      } while (piVar5 != (int *)&uStack_60);
      if (((int)uStack_60 == iVar3) && (uStack_60._4_4_ == iVar2)) {
        if ((*(long *)(param_1 + 0x48) != local_88 || *(long *)(param_1 + 0x50) != uStack_80) ||
           ((*(long *)(param_1 + 0x58) != local_78 || *(long *)(param_1 + 0x60) != lStack_70 ||
            (*(long *)(param_1 + 0x68) != local_68 || *(long *)(param_1 + 0x70) != uStack_60)))) {
          *param_2 = 1;
          *(long *)(param_1 + 0x48) = local_88;
          *(long *)(param_1 + 0x50) = uStack_80;
          *(long *)(param_1 + 0x58) = local_78;
          *(long *)(param_1 + 0x60) = lStack_70;
          *(long *)(param_1 + 0x68) = local_68;
          *(long *)(param_1 + 0x70) = uStack_60;
          *(uint *)(param_1 + 0x38) =
               (*(ushort *)(param_1 + 0x56) & 1) << 0x10 | *(ushort *)(param_1 + 0x56) & 0xfe00;
        }
        goto LAB_0040cb20;
      }
    }
  }
  uVar6 = 1;
LAB_0040cb20:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

