
void dropCell(long param_1,int param_2,int param_3,int *param_4)

{
  ushort *dest;
  byte bVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  long lVar5;
  
  if (*param_4 != 0) {
    return;
  }
  dest = (ushort *)(*(long *)(param_1 + 0x60) + (long)param_2 * 2);
  uVar2 = (uint)(*dest >> 8) | (*dest & 0xff00ff) << 8;
  if (*(uint *)(*(long *)(param_1 + 0x48) + 0x38) < uVar2 + param_3) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11acd,&DAT_01004379);
    *param_4 = 0xb;
  }
  else {
    lVar5 = *(long *)(param_1 + 0x50);
    bVar1 = *(byte *)(param_1 + 9);
    iVar4 = freeSpace(param_1,uVar2);
    if (iVar4 == 0) {
      uVar3 = *(short *)(param_1 + 0x18) - 1;
      *(ushort *)(param_1 + 0x18) = uVar3;
      if (uVar3 == 0) {
        lVar5 = lVar5 + (ulong)bVar1;
        *(undefined4 *)(lVar5 + 1) = 0;
        *(undefined1 *)(lVar5 + 7) = 0;
        *(char *)(lVar5 + 5) = (char)((uint)*(undefined4 *)(*(long *)(param_1 + 0x48) + 0x38) >> 8);
        *(char *)(lVar5 + 6) = (char)*(undefined4 *)(*(long *)(param_1 + 0x48) + 0x38);
        *(uint *)(param_1 + 0x14) =
             (*(int *)(*(long *)(param_1 + 0x48) + 0x38) -
             ((uint)*(byte *)(param_1 + 9) + (uint)*(byte *)(param_1 + 10))) + -8;
      }
      else {
        memmoveFast((____u8)dest,(____u8)(dest + 1),(long)(int)(((uint)uVar3 - param_2) * 2));
        lVar5 = lVar5 + (ulong)bVar1;
        *(undefined1 *)(lVar5 + 3) = *(undefined1 *)(param_1 + 0x19);
        *(undefined1 *)(lVar5 + 4) = *(undefined1 *)(param_1 + 0x18);
        *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + 2;
      }
    }
    else {
      *param_4 = iVar4;
    }
  }
  return;
}

