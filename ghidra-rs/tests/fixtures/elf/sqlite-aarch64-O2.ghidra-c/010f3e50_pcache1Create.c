
____u8 pcache1Create(int param_1,int param_2,int param_3)

{
  ____u8 dest;
  ____u8 puVar1;
  usize len;
  undefined1 *puVar2;
  undefined8 uVar3;
  
  len = (usize)(pcache1_g._84_4_ * 0x50 + 0x58);
  dest = (____u8)sqlite3Malloc(len);
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,len);
    puVar2 = pcache1_g;
    if (pcache1_g._84_4_ != 0) {
      puVar2 = dest + 0x58;
      dest[0x68] = 10;
      dest[0x69] = 0;
      dest[0x6a] = 0;
      dest[0x6b] = 0;
    }
    if (*(short *)(puVar2 + 0x2e) == 0) {
      puVar2[0x2e] = 1;
      puVar2[0x2f] = 0;
      *(undefined1 **)(puVar2 + 0x40) = puVar2 + 0x18;
      *(undefined1 **)(puVar2 + 0x48) = puVar2 + 0x18;
    }
    *(undefined1 **)dest = puVar2;
    *(int *)(dest + 0x10) = param_1;
    *(int *)(dest + 0x14) = param_2;
    *(int *)(dest + 0x18) = param_1 + param_2 + 0x38;
    *(uint *)(dest + 0x1c) = (uint)(param_3 != 0);
    pcache1ResizeHash(dest);
    if (param_3 == 0) {
      puVar1 = dest + 0x30;
    }
    else {
      dest[0x20] = 10;
      dest[0x21] = 0;
      dest[0x22] = 0;
      dest[0x23] = 0;
      uVar3 = NEON_rev64(*(undefined8 *)(puVar2 + 8),4);
      puVar1 = puVar2 + 0x14;
      *(ulong *)(puVar2 + 0xc) =
           CONCAT44((int)((ulong)uVar3 >> 0x20) - (int)((ulong)*(undefined8 *)(puVar2 + 8) >> 0x20),
                    (int)uVar3 + 10);
    }
    *(____u8 *)(dest + 8) = puVar1;
    if (*(int *)(dest + 0x3c) == 0) {
      pcache1Destroy(dest);
      dest = (____u8)0x0;
    }
  }
  return dest;
}

