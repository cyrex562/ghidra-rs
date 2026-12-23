
undefined8 btreeSetHasContent(long param_1,uint param_2)

{
  uint uVar1;
  uint *puVar2;
  undefined8 uVar3;
  
  if (*(uint **)(param_1 + 0x60) == (uint *)0x0) {
    uVar1 = *(uint *)(param_1 + 0x40);
    puVar2 = (uint *)sqlite3Malloc(0x200);
    if (puVar2 == (uint *)0x0) {
      *(undefined8 *)(param_1 + 0x60) = 0;
      return 7;
    }
    *puVar2 = uVar1;
    puVar2[0x7e] = 0;
    puVar2[0x7f] = 0;
    puVar2[0x7c] = 0;
    puVar2[0x7d] = 0;
    puVar2[0x3f] = 0;
    puVar2[0x40] = 0;
    puVar2[0x3d] = 0;
    puVar2[0x3e] = 0;
    puVar2[0x3b] = 0;
    puVar2[0x3c] = 0;
    puVar2[0x39] = 0;
    puVar2[0x3a] = 0;
    puVar2[0x37] = 0;
    puVar2[0x38] = 0;
    puVar2[0x35] = 0;
    puVar2[0x36] = 0;
    puVar2[0x33] = 0;
    puVar2[0x34] = 0;
    puVar2[0x31] = 0;
    puVar2[0x32] = 0;
    puVar2[0x2f] = 0;
    puVar2[0x30] = 0;
    puVar2[0x2d] = 0;
    puVar2[0x2e] = 0;
    puVar2[0x2b] = 0;
    puVar2[0x2c] = 0;
    puVar2[0x29] = 0;
    puVar2[0x2a] = 0;
    puVar2[0x27] = 0;
    puVar2[0x28] = 0;
    puVar2[0x25] = 0;
    puVar2[0x26] = 0;
    puVar2[0x23] = 0;
    puVar2[0x24] = 0;
    puVar2[0x21] = 0;
    puVar2[0x22] = 0;
    puVar2[0x1f] = 0;
    puVar2[0x20] = 0;
    puVar2[0x1d] = 0;
    puVar2[0x1e] = 0;
    puVar2[0x1b] = 0;
    puVar2[0x1c] = 0;
    puVar2[0x19] = 0;
    puVar2[0x1a] = 0;
    puVar2[0x17] = 0;
    puVar2[0x18] = 0;
    puVar2[0x15] = 0;
    puVar2[0x16] = 0;
    puVar2[0x13] = 0;
    puVar2[0x14] = 0;
    puVar2[0x11] = 0;
    puVar2[0x12] = 0;
    puVar2[0xf] = 0;
    puVar2[0x10] = 0;
    puVar2[0xd] = 0;
    puVar2[0xe] = 0;
    puVar2[0xb] = 0;
    puVar2[0xc] = 0;
    puVar2[9] = 0;
    puVar2[10] = 0;
    puVar2[7] = 0;
    puVar2[8] = 0;
    puVar2[5] = 0;
    puVar2[6] = 0;
    puVar2[3] = 0;
    puVar2[4] = 0;
    puVar2[1] = 0;
    puVar2[2] = 0;
    puVar2[0x47] = 0;
    puVar2[0x48] = 0;
    puVar2[0x45] = 0;
    puVar2[0x46] = 0;
    puVar2[0x4b] = 0;
    puVar2[0x4c] = 0;
    puVar2[0x49] = 0;
    puVar2[0x4a] = 0;
    puVar2[0x4f] = 0;
    puVar2[0x50] = 0;
    puVar2[0x4d] = 0;
    puVar2[0x4e] = 0;
    puVar2[0x53] = 0;
    puVar2[0x54] = 0;
    puVar2[0x51] = 0;
    puVar2[0x52] = 0;
    puVar2[0x57] = 0;
    puVar2[0x58] = 0;
    puVar2[0x55] = 0;
    puVar2[0x56] = 0;
    puVar2[0x5b] = 0;
    puVar2[0x5c] = 0;
    puVar2[0x59] = 0;
    puVar2[0x5a] = 0;
    puVar2[0x5f] = 0;
    puVar2[0x60] = 0;
    puVar2[0x5d] = 0;
    puVar2[0x5e] = 0;
    puVar2[99] = 0;
    puVar2[100] = 0;
    puVar2[0x61] = 0;
    puVar2[0x62] = 0;
    puVar2[0x67] = 0;
    puVar2[0x68] = 0;
    puVar2[0x65] = 0;
    puVar2[0x66] = 0;
    puVar2[0x6b] = 0;
    puVar2[0x6c] = 0;
    puVar2[0x69] = 0;
    puVar2[0x6a] = 0;
    puVar2[0x6f] = 0;
    puVar2[0x70] = 0;
    puVar2[0x6d] = 0;
    puVar2[0x6e] = 0;
    puVar2[0x73] = 0;
    puVar2[0x74] = 0;
    puVar2[0x71] = 0;
    puVar2[0x72] = 0;
    puVar2[0x77] = 0;
    puVar2[0x78] = 0;
    puVar2[0x75] = 0;
    puVar2[0x76] = 0;
    puVar2[0x7b] = 0;
    puVar2[0x7c] = 0;
    puVar2[0x79] = 0;
    puVar2[0x7a] = 0;
    puVar2[0x43] = 0;
    puVar2[0x44] = 0;
    puVar2[0x41] = 0;
    puVar2[0x42] = 0;
    *(uint **)(param_1 + 0x60) = puVar2;
  }
  else {
    uVar1 = **(uint **)(param_1 + 0x60);
  }
  if (uVar1 < param_2) {
    return 0;
  }
  uVar3 = sqlite3BitvecSet();
  return uVar3;
}

