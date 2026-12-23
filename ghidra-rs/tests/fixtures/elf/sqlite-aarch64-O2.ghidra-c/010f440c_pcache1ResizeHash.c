
void pcache1ResizeHash(long param_1)

{
  uint uVar1;
  uint uVar2;
  long lVar3;
  int iVar4;
  ____u8 dest;
  uint uVar5;
  ulong uVar6;
  long lVar7;
  long lVar8;
  
  uVar5 = *(int *)(param_1 + 0x3c) * 2;
  if (uVar5 < 0x101) {
    uVar5 = 0x100;
  }
  if ((*(int *)(param_1 + 0x3c) != 0) && (sqlite3Hooks_0 != (code *)0x0)) {
    (*sqlite3Hooks_0)();
  }
  dest = (____u8)sqlite3Malloc((ulong)uVar5 << 3);
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,(ulong)uVar5 << 3);
  }
  if ((*(int *)(param_1 + 0x3c) != 0) && (sqlite3Hooks_1 != (code *)0x0)) {
    (*sqlite3Hooks_1)();
  }
  if (dest == (____u8)0x0) {
    return;
  }
  uVar1 = *(uint *)(param_1 + 0x3c);
  lVar8 = *(long *)(param_1 + 0x40);
  if (uVar1 == 0) {
    if (lVar8 == 0) goto LAB_010f4528;
  }
  else {
    uVar6 = 0;
    do {
      lVar3 = *(long *)(lVar8 + uVar6 * 8);
      while (lVar3 != 0) {
        uVar2 = 0;
        if (uVar5 != 0) {
          uVar2 = *(uint *)(lVar3 + 0x10) / uVar5;
        }
        uVar2 = *(uint *)(lVar3 + 0x10) - uVar2 * uVar5;
        lVar7 = *(long *)(lVar3 + 0x18);
        *(undefined8 *)(lVar3 + 0x18) = *(undefined8 *)(dest + (ulong)uVar2 * 8);
        *(long *)(dest + (ulong)uVar2 * 8) = lVar3;
        lVar3 = lVar7;
      }
      uVar6 = uVar6 + 1;
    } while (uVar6 != uVar1);
  }
  if (sqlite3Config != 0) {
    iVar4 = (*DAT_01118580)(lVar8);
    sqlite3Stat = sqlite3Stat - iVar4;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(lVar8);
LAB_010f4528:
  *(____u8 *)(param_1 + 0x40) = dest;
  *(uint *)(param_1 + 0x3c) = uVar5;
  return;
}

