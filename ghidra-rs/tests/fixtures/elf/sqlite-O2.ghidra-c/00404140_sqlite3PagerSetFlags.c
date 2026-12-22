
void sqlite3PagerSetFlags(long param_1,uint param_2)

{
  byte bVar1;
  uint uVar2;
  byte bVar3;
  
  if (*(char *)(param_1 + 0x10) == '\0') {
    uVar2 = param_2 & 7;
    *(bool *)(param_1 + 0xb) = uVar2 == 1;
    *(bool *)(param_1 + 0xc) = 2 < uVar2;
    *(bool *)(param_1 + 0xd) = uVar2 == 4;
    if (uVar2 == 1) {
      *(undefined2 *)(param_1 + 0xe) = 0;
    }
    else {
      if ((param_2 & 8) == 0) {
        bVar1 = 8;
        bVar3 = 2;
      }
      else {
        bVar1 = 0xc;
        bVar3 = 3;
      }
      *(byte *)(param_1 + 0xe) = bVar3;
      if (2 < uVar2) {
        bVar1 = bVar3 | bVar1;
      }
      *(byte *)(param_1 + 0xf) = bVar1;
      if ((param_2 & 0x10) != 0) {
        *(byte *)(param_1 + 0xf) = *(byte *)(param_1 + 0xf) | 0xc;
      }
    }
  }
  else {
    *(undefined4 *)(param_1 + 0xb) = 1;
    *(undefined1 *)(param_1 + 0xf) = 0;
  }
  bVar1 = *(byte *)(param_1 + 0x19) | 1;
  if ((param_2 & 0x20) != 0) {
    bVar1 = *(byte *)(param_1 + 0x19) & 0xfe;
  }
  *(byte *)(param_1 + 0x19) = bVar1;
  return;
}

