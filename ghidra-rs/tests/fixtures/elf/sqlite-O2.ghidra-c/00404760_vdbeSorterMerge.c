
undefined8 vdbeSorterMerge(long param_1,undefined4 *param_2,undefined4 *param_3)

{
  undefined4 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined4 *puVar4;
  undefined4 *puVar5;
  long in_FS_OFFSET;
  undefined4 local_4c;
  undefined8 local_48;
  long local_40;
  
  puVar5 = param_2 + 4;
  puVar4 = param_3 + 4;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_4c = 0;
  puVar3 = &local_48;
  local_48 = 0;
  do {
    while( true ) {
      iVar2 = (**(code **)(param_1 + 0x40))(param_1,&local_4c,puVar5,*param_2,puVar4,*param_3);
      if (0 < iVar2) break;
      *puVar3 = param_2;
      puVar1 = *(undefined4 **)(param_2 + 2);
      if (puVar1 == (undefined4 *)0x0) {
        *(undefined4 **)(param_2 + 2) = param_3;
LAB_00404814:
        if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
          __stack_chk_fail();
        }
        return local_48;
      }
      puVar3 = (undefined8 *)(param_2 + 2);
      puVar5 = puVar1 + 4;
      param_2 = puVar1;
    }
    *puVar3 = param_3;
    puVar1 = *(undefined4 **)(param_3 + 2);
    local_4c = 0;
    if (puVar1 == (undefined4 *)0x0) {
      *(undefined4 **)(param_3 + 2) = param_2;
      goto LAB_00404814;
    }
    puVar3 = (undefined8 *)(param_3 + 2);
    puVar4 = puVar1 + 4;
    param_3 = puVar1;
  } while( true );
}

