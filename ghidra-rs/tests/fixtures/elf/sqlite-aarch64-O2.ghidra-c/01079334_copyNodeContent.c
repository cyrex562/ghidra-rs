
void copyNodeContent(long param_1,undefined1 *param_2,int *param_3)

{
  ____const_u8 src;
  long lVar1;
  long lVar2;
  ushort uVar3;
  uint uVar4;
  int iVar5;
  long lVar6;
  
  if (*param_3 != 0) {
    return;
  }
  lVar2 = *(long *)(param_1 + 0x48);
  lVar6 = *(long *)(param_2 + 0x50);
  src = (____const_u8)(*(long *)(param_1 + 0x50) + (ulong)*(byte *)(param_1 + 9));
  uVar3 = *(ushort *)(src + 5);
  uVar4 = (uint)(uVar3 >> 8) | (uVar3 & 0xff00ff) << 8;
  lVar1 = 100;
  if (*(int *)(param_2 + 4) != 1) {
    lVar1 = 0;
  }
  memcpyFast((____u8)(lVar6 + (ulong)uVar4),(____const_u8)(*(long *)(param_1 + 0x50) + (ulong)uVar4)
             ,(ulong)(*(int *)(lVar2 + 0x38) - uVar4));
  memcpyFast((____u8)(lVar6 + lVar1),src,
             (ulong)*(ushort *)(param_1 + 0x12) + (ulong)*(ushort *)(param_1 + 0x18) * 2);
  *param_2 = 0;
  iVar5 = btreeInitPage(param_2);
  if ((iVar5 == 0) && (iVar5 = btreeComputeFreeSpace(param_2), iVar5 == 0)) {
    if (*(char *)(lVar2 + 0x21) == '\0') {
      return;
    }
    iVar5 = setChildPtrmaps(param_2);
  }
  *param_3 = iVar5;
  return;
}

