
void sqlite3VdbeSwap(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  long lVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  long in_FS_OFFSET;
  undefined8 auStack_148 [39];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  puVar3 = param_1;
  puVar4 = auStack_148;
  for (lVar2 = 0x26; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = *puVar3;
    puVar3 = puVar3 + 1;
    puVar4 = puVar4 + 1;
  }
  puVar3 = param_2;
  puVar4 = param_1;
  for (lVar2 = 0x26; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = *puVar3;
    puVar3 = puVar3 + 1;
    puVar4 = puVar4 + 1;
  }
  puVar3 = auStack_148;
  puVar4 = param_2;
  for (lVar2 = 0x26; lVar2 != 0; lVar2 = lVar2 + -1) {
    *puVar4 = *puVar3;
    puVar3 = puVar3 + 1;
    puVar4 = puVar4 + 1;
  }
  uVar1 = param_1[2];
  param_1[2] = param_2[2];
  param_2[2] = uVar1;
  uVar1 = param_1[1];
  param_1[1] = param_2[1];
  param_2[1] = uVar1;
  uVar1 = param_1[0x1f];
  param_1[0x1f] = param_2[0x1f];
  param_2[0x1f] = uVar1;
  *(undefined4 *)((long)param_2 + 0x11c) = *(undefined4 *)((long)param_1 + 0x11c);
  *(undefined1 *)((long)param_2 + 0xcc) = *(undefined1 *)((long)param_1 + 0xcc);
  uVar1 = param_1[0x1c];
  param_2[0x1b] = param_1[0x1b];
  param_2[0x1c] = uVar1;
  uVar1 = *(undefined8 *)((long)param_1 + 0xec);
  *(undefined8 *)((long)param_2 + 0xe4) = *(undefined8 *)((long)param_1 + 0xe4);
  *(undefined8 *)((long)param_2 + 0xec) = uVar1;
  *(int *)((long)param_2 + 0xec) = *(int *)((long)param_2 + 0xec) + 1;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

