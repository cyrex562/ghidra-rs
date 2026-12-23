
uint sqlite3BitvecSet(uint *param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint *puVar6;
  ____u8 dest;
  ulong uVar7;
  long lVar8;
  
  if (param_1 == (uint *)0x0) {
    return 0;
  }
  uVar3 = *param_1;
  uVar4 = param_2 - 1;
  while( true ) {
    if (uVar3 < 0xf81) {
      *(byte *)((long)param_1 + (ulong)(uVar4 >> 3) + 0x10) =
           *(byte *)((long)param_1 + (ulong)(uVar4 >> 3) + 0x10) | (byte)(1 << (ulong)(uVar4 & 7));
      return 0;
    }
    uVar1 = param_1[2];
    if (uVar1 == 0) break;
    uVar2 = 0;
    if (uVar1 != 0) {
      uVar2 = uVar4 / uVar1;
    }
    puVar6 = *(uint **)(param_1 + (ulong)uVar2 * 2 + 4);
    if (puVar6 == (uint *)0x0) {
      puVar6 = (uint *)sqlite3Malloc(0x200);
      if (puVar6 == (uint *)0x0) {
        (param_1 + (ulong)uVar2 * 2 + 4)[0] = 0;
        (param_1 + (ulong)uVar2 * 2 + 4)[1] = 0;
        return 7;
      }
      *puVar6 = uVar1;
      puVar6[0x7e] = 0;
      puVar6[0x7f] = 0;
      puVar6[0x7c] = 0;
      puVar6[0x7d] = 0;
      puVar6[0x3f] = 0;
      puVar6[0x40] = 0;
      puVar6[0x3d] = 0;
      puVar6[0x3e] = 0;
      puVar6[0x3b] = 0;
      puVar6[0x3c] = 0;
      puVar6[0x39] = 0;
      puVar6[0x3a] = 0;
      puVar6[0x37] = 0;
      puVar6[0x38] = 0;
      puVar6[0x35] = 0;
      puVar6[0x36] = 0;
      puVar6[0x33] = 0;
      puVar6[0x34] = 0;
      puVar6[0x31] = 0;
      puVar6[0x32] = 0;
      puVar6[0x2f] = 0;
      puVar6[0x30] = 0;
      puVar6[0x2d] = 0;
      puVar6[0x2e] = 0;
      puVar6[0x2b] = 0;
      puVar6[0x2c] = 0;
      puVar6[0x29] = 0;
      puVar6[0x2a] = 0;
      puVar6[0x27] = 0;
      puVar6[0x28] = 0;
      puVar6[0x25] = 0;
      puVar6[0x26] = 0;
      puVar6[0x23] = 0;
      puVar6[0x24] = 0;
      puVar6[0x21] = 0;
      puVar6[0x22] = 0;
      puVar6[0x1f] = 0;
      puVar6[0x20] = 0;
      puVar6[0x1d] = 0;
      puVar6[0x1e] = 0;
      puVar6[0x1b] = 0;
      puVar6[0x1c] = 0;
      puVar6[0x19] = 0;
      puVar6[0x1a] = 0;
      puVar6[0x17] = 0;
      puVar6[0x18] = 0;
      puVar6[0x15] = 0;
      puVar6[0x16] = 0;
      puVar6[0x13] = 0;
      puVar6[0x14] = 0;
      puVar6[0x11] = 0;
      puVar6[0x12] = 0;
      puVar6[0xf] = 0;
      puVar6[0x10] = 0;
      puVar6[0xd] = 0;
      puVar6[0xe] = 0;
      puVar6[0xb] = 0;
      puVar6[0xc] = 0;
      puVar6[9] = 0;
      puVar6[10] = 0;
      puVar6[7] = 0;
      puVar6[8] = 0;
      puVar6[5] = 0;
      puVar6[6] = 0;
      puVar6[3] = 0;
      puVar6[4] = 0;
      puVar6[1] = 0;
      puVar6[2] = 0;
      puVar6[0x47] = 0;
      puVar6[0x48] = 0;
      puVar6[0x45] = 0;
      puVar6[0x46] = 0;
      puVar6[0x4b] = 0;
      puVar6[0x4c] = 0;
      puVar6[0x49] = 0;
      puVar6[0x4a] = 0;
      puVar6[0x4f] = 0;
      puVar6[0x50] = 0;
      puVar6[0x4d] = 0;
      puVar6[0x4e] = 0;
      puVar6[0x53] = 0;
      puVar6[0x54] = 0;
      puVar6[0x51] = 0;
      puVar6[0x52] = 0;
      puVar6[0x57] = 0;
      puVar6[0x58] = 0;
      puVar6[0x55] = 0;
      puVar6[0x56] = 0;
      puVar6[0x5b] = 0;
      puVar6[0x5c] = 0;
      puVar6[0x59] = 0;
      puVar6[0x5a] = 0;
      puVar6[0x5f] = 0;
      puVar6[0x60] = 0;
      puVar6[0x5d] = 0;
      puVar6[0x5e] = 0;
      puVar6[99] = 0;
      puVar6[100] = 0;
      puVar6[0x61] = 0;
      puVar6[0x62] = 0;
      puVar6[0x67] = 0;
      puVar6[0x68] = 0;
      puVar6[0x65] = 0;
      puVar6[0x66] = 0;
      puVar6[0x6b] = 0;
      puVar6[0x6c] = 0;
      puVar6[0x69] = 0;
      puVar6[0x6a] = 0;
      puVar6[0x6f] = 0;
      puVar6[0x70] = 0;
      puVar6[0x6d] = 0;
      puVar6[0x6e] = 0;
      puVar6[0x73] = 0;
      puVar6[0x74] = 0;
      puVar6[0x71] = 0;
      puVar6[0x72] = 0;
      puVar6[0x77] = 0;
      puVar6[0x78] = 0;
      puVar6[0x75] = 0;
      puVar6[0x76] = 0;
      puVar6[0x7b] = 0;
      puVar6[0x7c] = 0;
      puVar6[0x79] = 0;
      puVar6[0x7a] = 0;
      puVar6[0x43] = 0;
      puVar6[0x44] = 0;
      puVar6[0x41] = 0;
      puVar6[0x42] = 0;
      *(uint **)(param_1 + (ulong)uVar2 * 2 + 4) = puVar6;
    }
    uVar3 = *puVar6;
    uVar4 = uVar4 - uVar2 * uVar1;
    param_1 = puVar6;
  }
  puVar6 = param_1 + 4;
  uVar3 = uVar4 + 1;
  uVar7 = (ulong)(uVar4 % 0x7c);
  uVar4 = puVar6[uVar7];
  if (uVar4 == 0) {
    uVar4 = param_1[1];
    if (uVar4 < 0x7b) {
LAB_01051f90:
      puVar6[uVar7] = uVar3;
      param_1[1] = uVar4 + 1;
      return 0;
    }
  }
  else {
    do {
      if (uVar4 == uVar3) {
        return 0;
      }
      uVar4 = 0;
      if ((int)uVar7 + 1U < 0x7c) {
        uVar4 = (int)uVar7 + 1;
      }
      uVar7 = (ulong)uVar4;
      uVar4 = puVar6[uVar7];
    } while (uVar4 != 0);
    uVar4 = param_1[1];
    if (uVar4 < 0x3e) goto LAB_01051f90;
  }
  dest = (____u8)sqlite3Malloc(0x1f0);
  if (dest == (____u8)0x0) {
    uVar3 = 7;
  }
  else {
    memcpyFast(dest,(____const_u8)(param_1 + 4),0x1f0);
    uVar4 = *param_1;
    param_1[6] = 0;
    param_1[7] = 0;
    puVar6[0] = 0;
    puVar6[1] = 0;
    param_1[10] = 0;
    param_1[0xb] = 0;
    param_1[8] = 0;
    param_1[9] = 0;
    param_1[0xe] = 0;
    param_1[0xf] = 0;
    param_1[0xc] = 0;
    param_1[0xd] = 0;
    param_1[0x12] = 0;
    param_1[0x13] = 0;
    param_1[0x10] = 0;
    param_1[0x11] = 0;
    param_1[0x16] = 0;
    param_1[0x17] = 0;
    param_1[0x14] = 0;
    param_1[0x15] = 0;
    param_1[0x1a] = 0;
    param_1[0x1b] = 0;
    param_1[0x18] = 0;
    param_1[0x19] = 0;
    param_1[0x1e] = 0;
    param_1[0x1f] = 0;
    param_1[0x1c] = 0;
    param_1[0x1d] = 0;
    param_1[0x22] = 0;
    param_1[0x23] = 0;
    param_1[0x20] = 0;
    param_1[0x21] = 0;
    param_1[0x26] = 0;
    param_1[0x27] = 0;
    param_1[0x24] = 0;
    param_1[0x25] = 0;
    param_1[0x2a] = 0;
    param_1[0x2b] = 0;
    param_1[0x28] = 0;
    param_1[0x29] = 0;
    param_1[0x2e] = 0;
    param_1[0x2f] = 0;
    param_1[0x2c] = 0;
    param_1[0x2d] = 0;
    param_1[0x32] = 0;
    param_1[0x33] = 0;
    param_1[0x30] = 0;
    param_1[0x31] = 0;
    param_1[0x36] = 0;
    param_1[0x37] = 0;
    param_1[0x34] = 0;
    param_1[0x35] = 0;
    param_1[0x3a] = 0;
    param_1[0x3b] = 0;
    param_1[0x38] = 0;
    param_1[0x39] = 0;
    param_1[0x3e] = 0;
    param_1[0x3f] = 0;
    param_1[0x3c] = 0;
    param_1[0x3d] = 0;
    param_1[0x42] = 0;
    param_1[0x43] = 0;
    param_1[0x40] = 0;
    param_1[0x41] = 0;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
    param_1[0x44] = 0;
    param_1[0x45] = 0;
    param_1[0x4a] = 0;
    param_1[0x4b] = 0;
    param_1[0x48] = 0;
    param_1[0x49] = 0;
    param_1[0x4e] = 0;
    param_1[0x4f] = 0;
    param_1[0x4c] = 0;
    param_1[0x4d] = 0;
    param_1[0x52] = 0;
    param_1[0x53] = 0;
    param_1[0x50] = 0;
    param_1[0x51] = 0;
    param_1[0x56] = 0;
    param_1[0x57] = 0;
    param_1[0x54] = 0;
    param_1[0x55] = 0;
    param_1[0x5a] = 0;
    param_1[0x5b] = 0;
    param_1[0x58] = 0;
    param_1[0x59] = 0;
    param_1[0x5e] = 0;
    param_1[0x5f] = 0;
    param_1[0x5c] = 0;
    param_1[0x5d] = 0;
    param_1[0x62] = 0;
    param_1[99] = 0;
    param_1[0x60] = 0;
    param_1[0x61] = 0;
    param_1[0x66] = 0;
    param_1[0x67] = 0;
    param_1[100] = 0;
    param_1[0x65] = 0;
    param_1[0x6a] = 0;
    param_1[0x6b] = 0;
    param_1[0x68] = 0;
    param_1[0x69] = 0;
    param_1[0x6e] = 0;
    param_1[0x6f] = 0;
    param_1[0x6c] = 0;
    param_1[0x6d] = 0;
    param_1[0x72] = 0;
    param_1[0x73] = 0;
    param_1[0x70] = 0;
    param_1[0x71] = 0;
    param_1[0x76] = 0;
    param_1[0x77] = 0;
    param_1[0x74] = 0;
    param_1[0x75] = 0;
    param_1[0x7a] = 0;
    param_1[0x7b] = 0;
    param_1[0x78] = 0;
    param_1[0x79] = 0;
    param_1[0x7e] = 0;
    param_1[0x7f] = 0;
    param_1[0x7c] = 0;
    param_1[0x7d] = 0;
    param_1[2] = (uint)(((ulong)uVar4 + 0x3d) / 0x3e);
    uVar3 = sqlite3BitvecSet(param_1,uVar3);
    lVar8 = 0;
    do {
      if (*(int *)(dest + lVar8) != 0) {
        uVar4 = sqlite3BitvecSet(param_1);
        uVar3 = uVar4 | uVar3;
      }
      lVar8 = lVar8 + 4;
    } while (lVar8 != 0x1f0);
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
  return uVar3;
}

