
void dropCell_part_0(long param_1,int param_2,int param_3,undefined4 *param_4)

{
  byte bVar1;
  long lVar2;
  ushort uVar3;
  int iVar4;
  ushort *__dest;
  ulong uVar5;
  
  __dest = (ushort *)((long)(param_2 * 2) + *(long *)(param_1 + 0x60));
  if (*(uint *)(*(long *)(param_1 + 0x48) + 0x38) <
      (uint)(ushort)(*__dest << 8 | *__dest >> 8) + param_3) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11acd,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    *param_4 = 0xb;
    return;
  }
  lVar2 = *(long *)(param_1 + 0x50);
  bVar1 = *(byte *)(param_1 + 9);
  iVar4 = freeSpace();
  if (iVar4 != 0) {
    *param_4 = 0xb;
    return;
  }
  uVar5 = (ulong)bVar1;
  uVar3 = *(short *)(param_1 + 0x18) - 1;
  *(ushort *)(param_1 + 0x18) = uVar3;
  if (uVar3 == 0) {
    *(undefined4 *)(lVar2 + 1 + uVar5) = 0;
    *(undefined1 *)(lVar2 + 7 + uVar5) = 0;
    *(char *)(lVar2 + 5 + uVar5) =
         (char)((uint)*(undefined4 *)(*(long *)(param_1 + 0x48) + 0x38) >> 8);
    *(char *)(lVar2 + 6 + uVar5) = (char)*(undefined4 *)(*(long *)(param_1 + 0x48) + 0x38);
    *(uint *)(param_1 + 0x14) =
         ((*(int *)(*(long *)(param_1 + 0x48) + 0x38) + -8) - (uint)*(byte *)(param_1 + 9)) -
         (uint)*(byte *)(param_1 + 10);
    return;
  }
  memmove(__dest,__dest + 1,(long)(int)(((uint)uVar3 - param_2) * 2));
  *(undefined1 *)(lVar2 + 3 + uVar5) = *(undefined1 *)(param_1 + 0x19);
  *(char *)(lVar2 + 4 + uVar5) = (char)*(undefined2 *)(param_1 + 0x18);
  *(int *)(param_1 + 0x14) = *(int *)(param_1 + 0x14) + 2;
  return;
}

