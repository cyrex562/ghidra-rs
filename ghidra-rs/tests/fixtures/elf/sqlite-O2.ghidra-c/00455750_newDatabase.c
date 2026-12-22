
ulong newDatabase(long param_1)

{
  char cVar1;
  undefined2 uVar2;
  undefined4 uVar3;
  long lVar4;
  char *pcVar5;
  ulong uVar6;
  
  if (*(int *)(param_1 + 0x40) != 0) {
    return 0;
  }
  lVar4 = *(long *)(param_1 + 0x18);
  pcVar5 = *(char **)(lVar4 + 0x50);
  uVar6 = sqlite3PagerWrite(*(undefined8 *)(lVar4 + 0x70));
  if ((int)uVar6 == 0) {
    pcVar5[0] = 'S';
    pcVar5[1] = 'Q';
    pcVar5[2] = 'L';
    pcVar5[3] = 'i';
    pcVar5[4] = 't';
    pcVar5[5] = 'e';
    pcVar5[6] = ' ';
    pcVar5[7] = 'f';
    pcVar5[8] = 'o';
    pcVar5[9] = 'r';
    pcVar5[10] = 'm';
    pcVar5[0xb] = 'a';
    pcVar5[0xc] = 't';
    pcVar5[0xd] = ' ';
    pcVar5[0xe] = '3';
    pcVar5[0xf] = '\0';
    pcVar5[0x10] = (char)((uint)*(undefined4 *)(param_1 + 0x34) >> 8);
    uVar2 = *(undefined2 *)(param_1 + 0x36);
    pcVar5[0x12] = '\x01';
    pcVar5[0x13] = '\x01';
    pcVar5[0x11] = (char)uVar2;
    uVar3 = *(undefined4 *)(param_1 + 0x34);
    cVar1 = *(char *)(param_1 + 0x38);
    pcVar5[0x15] = '@';
    pcVar5[0x14] = (char)uVar3 - cVar1;
    pcVar5[0x16] = ' ';
    pcVar5[0x17] = ' ';
    *(undefined1 (*) [16])(pcVar5 + 0x48) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(pcVar5 + 0x18) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(pcVar5 + 0x28) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(pcVar5 + 0x38) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(pcVar5 + 0x54) = (undefined1  [16])0x0;
    zeroPage(lVar4,0xd);
    *(ushort *)(param_1 + 0x28) = *(ushort *)(param_1 + 0x28) | 2;
    uVar6 = uVar6 & 0xffffffff;
    *(uint *)(pcVar5 + 0x34) = (uint)*(byte *)(param_1 + 0x21) << 0x18;
    *(uint *)(pcVar5 + 0x40) = (uint)*(byte *)(param_1 + 0x22) << 0x18;
    *(undefined4 *)(param_1 + 0x40) = 1;
    pcVar5[0x1f] = '\x01';
  }
  return uVar6;
}

