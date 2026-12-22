
ulong moveToRoot(byte *param_1)

{
  uint uVar1;
  byte bVar2;
  char *pcVar3;
  ulong uVar4;
  undefined8 uVar5;
  int iVar6;
  
  if ((char)param_1[0x54] < '\0') {
    iVar6 = *(int *)(param_1 + 0x50);
    if (iVar6 == 0) goto LAB_0042bfd0;
    if (2 < *param_1) {
      if (*param_1 == 4) {
        return (ulong)*(uint *)(param_1 + 4);
      }
      sqlite3_free(*(undefined8 *)(param_1 + 0x18));
      param_1[0x18] = 0;
      param_1[0x19] = 0;
      param_1[0x1a] = 0;
      param_1[0x1b] = 0;
      param_1[0x1c] = 0;
      param_1[0x1d] = 0;
      param_1[0x1e] = 0;
      param_1[0x1f] = 0;
      iVar6 = *(int *)(param_1 + 0x50);
      *param_1 = 1;
    }
    uVar4 = getAndInitPage(*(undefined8 *)(*(long *)(param_1 + 8) + 8),iVar6,param_1 + 0x88,0,
                           param_1[2]);
    if ((int)uVar4 != 0) {
      *param_1 = 1;
      return uVar4;
    }
    pcVar3 = *(char **)(param_1 + 0x88);
    param_1[0x54] = 0;
    param_1[0x55] = pcVar3[1];
LAB_0042be87:
    if ((*pcVar3 == '\0') || ((*(long *)(param_1 + 0x80) == 0) != (bool)pcVar3[1])) {
      uVar5 = 0x114de;
      goto LAB_0042bf0c;
    }
  }
  else {
    pcVar3 = *(char **)(param_1 + 0x88);
    if (param_1[0x54] == 0) goto LAB_0042be87;
    while( true ) {
      sqlite3PagerUnrefNotNull(*(undefined8 *)(pcVar3 + 0x70));
      bVar2 = param_1[0x54] - 1;
      param_1[0x54] = bVar2;
      if (bVar2 == 0) break;
      pcVar3 = *(char **)(param_1 + (long)(char)bVar2 * 8 + 0x90);
    }
    pcVar3 = *(char **)(param_1 + 0x90);
    *(char **)(param_1 + 0x88) = pcVar3;
  }
  param_1[1] = param_1[1] & 0xf1;
  param_1[0x56] = 0;
  param_1[0x57] = 0;
  param_1[0x46] = 0;
  param_1[0x47] = 0;
  if (*(short *)(pcVar3 + 0x18) != 0) {
    *param_1 = 0;
    return 0;
  }
  if (pcVar3[8] != '\0') {
LAB_0042bfd0:
    *param_1 = 1;
    return 0x10;
  }
  if (*(int *)(pcVar3 + 4) == 1) {
    uVar1 = *(uint *)(*(long *)(pcVar3 + 0x50) + 8 + (ulong)(byte)pcVar3[9]);
    *param_1 = 0;
    uVar4 = moveToChild(param_1,uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                                uVar1 << 0x18);
    return uVar4;
  }
  uVar5 = 0x114eb;
LAB_0042bf0c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar5,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

