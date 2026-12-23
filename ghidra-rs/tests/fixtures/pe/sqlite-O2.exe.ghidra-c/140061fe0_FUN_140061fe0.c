
undefined8 *
FUN_140061fe0(longlong *param_1,undefined8 *param_2,undefined8 *param_3,undefined8 param_4,
             undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined4 param_8,
             undefined8 param_9)

{
  undefined8 *puVar1;
  char *pcVar2;
  undefined8 *puVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined8 local_c8 [16];
  undefined8 local_48;
  
  local_48 = param_4;
  puVar1 = FUN_14001cfd0(*param_1,0x80);
  puVar5 = puVar1;
  if (puVar1 == (undefined8 *)0x0) {
    puVar5 = local_c8;
  }
  if (param_2 == (undefined8 *)0x0) {
    pcVar2 = (char *)FUN_14001cfd0(*param_1,0x49);
    if (pcVar2 != (char *)0x0) {
      pcVar2[0] = '\0';
      pcVar2[1] = '\0';
      pcVar2[2] = '\0';
      pcVar2[3] = '\0';
      pcVar2[4] = '\0';
      pcVar2[5] = '\0';
      pcVar2[6] = '\0';
      pcVar2[7] = '\0';
      pcVar2[8] = '\0';
      pcVar2[9] = '\0';
      pcVar2[10] = '\0';
      pcVar2[0xb] = '\0';
      pcVar2[0xc] = '\0';
      pcVar2[0xd] = '\0';
      pcVar2[0xe] = '\0';
      pcVar2[0xf] = '\0';
      pcVar2[0x30] = '\0';
      pcVar2[0x31] = '\0';
      pcVar2[0x32] = '\0';
      pcVar2[0x33] = '\0';
      pcVar2[0x34] = '\0';
      pcVar2[0x35] = '\0';
      pcVar2[0x36] = '\0';
      pcVar2[0x37] = '\0';
      pcVar2[0x38] = '\0';
      pcVar2[0x39] = '\0';
      pcVar2[0x3a] = '\0';
      pcVar2[0x3b] = '\0';
      pcVar2[0x3c] = '\0';
      pcVar2[0x3d] = '\0';
      pcVar2[0x3e] = '\0';
      pcVar2[0x3f] = '\0';
      pcVar2[0x20] = '\0';
      pcVar2[0x21] = '\0';
      pcVar2[0x22] = '\0';
      pcVar2[0x23] = '\0';
      pcVar2[0x24] = '\0';
      pcVar2[0x25] = '\0';
      pcVar2[0x26] = '\0';
      pcVar2[0x27] = '\0';
      pcVar2[0x28] = '\0';
      pcVar2[0x29] = '\0';
      pcVar2[0x2a] = '\0';
      pcVar2[0x2b] = '\0';
      pcVar2[0x2c] = '\0';
      pcVar2[0x2d] = '\0';
      pcVar2[0x2e] = '\0';
      pcVar2[0x2f] = '\0';
      pcVar2[0x10] = '\0';
      pcVar2[0x11] = '\0';
      pcVar2[0x12] = '\0';
      pcVar2[0x13] = '\0';
      pcVar2[0x14] = '\0';
      pcVar2[0x15] = '\0';
      pcVar2[0x16] = '\0';
      pcVar2[0x17] = '\0';
      pcVar2[0x18] = '\0';
      pcVar2[0x19] = '\0';
      pcVar2[0x1a] = '\0';
      pcVar2[0x1b] = '\0';
      pcVar2[0x1c] = '\0';
      pcVar2[0x1d] = '\0';
      pcVar2[0x1e] = '\0';
      pcVar2[0x1f] = '\0';
      pcVar2[0x40] = '\0';
      pcVar2[0x41] = '\0';
      pcVar2[0x42] = '\0';
      pcVar2[0x43] = '\0';
      pcVar2[0x44] = '\0';
      pcVar2[0x45] = '\0';
      pcVar2[0x46] = '\0';
      pcVar2[0x47] = '\0';
      *pcVar2 = -0x4d;
      pcVar2[0x32] = -1;
      pcVar2[0x33] = -1;
      *(char **)(pcVar2 + 8) = pcVar2 + 0x48;
      pcVar2[0x48] = '\0';
      pcVar2[0x28] = '\x01';
      pcVar2[0x29] = '\0';
      pcVar2[0x2a] = '\0';
      pcVar2[0x2b] = '\0';
    }
    param_2 = FUN_1400b0080(*param_1,pcVar2);
  }
  puVar3 = puVar1;
  if (puVar1 == (undefined8 *)0x0) {
    puVar3 = local_c8;
  }
  puVar3[4] = param_2;
  *(undefined1 *)puVar5 = 0x89;
  *(undefined4 *)((longlong)puVar3 + 4) = param_8;
  puVar3[1] = 0;
  iVar4 = *(int *)((longlong)param_1 + 0x84) + 1;
  *(int *)((longlong)param_1 + 0x84) = iVar4;
  *(int *)(puVar3 + 2) = iVar4;
  *(undefined8 *)((longlong)puVar3 + 0x14) = 0xffffffffffffffff;
  *(undefined2 *)((longlong)puVar3 + 2) = 0;
  if (param_3 == (undefined8 *)0x0) {
    if (*param_1 == 0) {
      param_3 = (undefined8 *)FUN_140002c10(0x78);
    }
    else {
      param_3 = FUN_14001cfd0(*param_1,0x78);
    }
    if (param_3 == (undefined8 *)0x0) {
      param_3 = (undefined8 *)0x0;
    }
    else {
      param_3[0xc] = 0;
      param_3[0xd] = 0;
      param_3[10] = 0;
      param_3[0xb] = 0;
      param_3[8] = 0;
      param_3[9] = 0;
      param_3[6] = 0;
      param_3[7] = 0;
      param_3[4] = 0;
      param_3[5] = 0;
      param_3[2] = 0;
      param_3[3] = 0;
      *param_3 = 0;
      param_3[1] = 0;
      param_3[0xe] = 0;
    }
  }
  puVar3 = puVar1;
  if (puVar1 == (undefined8 *)0x0) {
    puVar3 = local_c8;
  }
  puVar3[5] = param_3;
  puVar3[6] = local_48;
  puVar3[7] = param_5;
  puVar3[8] = param_6;
  puVar3[9] = param_7;
  puVar3[10] = 0;
  puVar3[0xb] = 0;
  puVar3[0xc] = param_9;
  puVar3[0xd] = 0;
  puVar3[0xe] = 0;
  puVar3[0xf] = 0;
  if (*(char *)(*param_1 + 99) != '\0') {
    FUN_140050200(*param_1,puVar5,(uint)(puVar5 != local_c8));
    puVar1 = (undefined8 *)0x0;
  }
  return puVar1;
}

