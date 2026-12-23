
long vdbeRecordCompareInt(undefined8 param_1,byte *param_2,long param_3)

{
  ulong *puVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  
  if (9 < param_2[1]) {
switchD_01074f10_caseD_0:
    lVar5 = sqlite3VdbeRecordCompareWithSkip();
    return lVar5;
  }
  uVar6 = 0;
  puVar1 = (ulong *)(param_2 + ((ulong)*param_2 & 0x3f));
  switch(param_2[1]) {
  default:
    goto switchD_01074f10_caseD_0;
  case 1:
    uVar6 = (ulong)(char)(byte)*puVar1;
    break;
  case 2:
    uVar6 = (ulong)CONCAT11((byte)*puVar1,*(byte *)((long)puVar1 + 1));
    break;
  case 3:
    bVar2 = *(byte *)((long)puVar1 + 1);
    bVar3 = *(byte *)((long)puVar1 + 2);
    uVar6 = (long)(char)(byte)*puVar1 << 0x10;
    goto LAB_01074f88;
  case 4:
    uVar6 = (long)(int)((uint)(byte)*puVar1 << 0x18) | (ulong)*(byte *)((long)puVar1 + 1) << 0x10;
    bVar2 = *(byte *)((long)puVar1 + 2);
    bVar3 = *(byte *)((long)puVar1 + 3);
LAB_01074f88:
    uVar6 = uVar6 | (ulong)bVar2 << 8 | (ulong)bVar3;
    break;
  case 5:
    uVar4 = (*(uint *)((long)puVar1 + 2) & 0xff00ff00) >> 8 |
            (*(uint *)((long)puVar1 + 2) & 0xff00ff) << 8;
    uVar6 = CONCAT44((int)CONCAT11((byte)*puVar1,*(byte *)((long)puVar1 + 1)),
                     uVar4 >> 0x10 | uVar4 << 0x10);
    break;
  case 6:
    uVar6 = (*puVar1 & 0xff00ff00ff00ff00) >> 8 | (*puVar1 & 0xff00ff00ff00ff) << 8;
    uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
    uVar6 = uVar6 >> 0x20 | uVar6 << 0x20;
    break;
  case 8:
    break;
  case 9:
    uVar6 = 1;
  }
  if ((long)uVar6 < **(long **)(param_3 + 8)) {
    return (long)*(char *)(param_3 + 0x14);
  }
  if (**(long **)(param_3 + 8) < (long)uVar6) {
    return (long)*(char *)(param_3 + 0x15);
  }
  if (*(ushort *)(param_3 + 0x10) < 2) {
    *(undefined1 *)(param_3 + 0x16) = 1;
    return (long)*(char *)(param_3 + 0x12);
  }
  lVar5 = sqlite3VdbeRecordCompareWithSkip();
  return lVar5;
}

