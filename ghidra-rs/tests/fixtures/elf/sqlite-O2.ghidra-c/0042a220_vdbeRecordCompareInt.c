
ulong vdbeRecordCompareInt(undefined8 param_1,byte *param_2,long param_3)

{
  uint uVar1;
  ulong uVar2;
  long lVar3;
  long lVar4;
  ulong *puVar5;
  ulong uVar6;
  bool bVar7;
  bool bVar8;
  
  puVar5 = (ulong *)(param_2 + (*param_2 & 0x3f));
  switch(param_2[1]) {
  default:
    uVar6 = sqlite3VdbeRecordCompareWithSkip(param_1,param_2,param_3,0);
    return uVar6;
  case 1:
    uVar6 = (ulong)(char)(byte)*puVar5;
    break;
  case 2:
    uVar6 = (ulong)(int)CONCAT11((byte)*puVar5,*(byte *)((long)puVar5 + 1));
    break;
  case 3:
    uVar6 = (ulong)(int)CONCAT12((byte)*puVar5,
                                 *(ushort *)((long)puVar5 + 1) << 8 |
                                 *(ushort *)((long)puVar5 + 1) >> 8);
    break;
  case 4:
    uVar1 = (uint)*puVar5;
    uVar6 = (ulong)(int)(uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 |
                        uVar1 << 0x18);
    break;
  case 5:
    uVar1 = *(uint *)((long)puVar5 + 2);
    uVar6 = CONCAT44((int)CONCAT11((byte)*puVar5,*(byte *)((long)puVar5 + 1)),
                     uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18
                    );
    break;
  case 6:
    uVar6 = *puVar5;
    uVar6 = uVar6 >> 0x38 | (uVar6 & 0xff000000000000) >> 0x28 | (uVar6 & 0xff0000000000) >> 0x18 |
            (uVar6 & 0xff00000000) >> 8 | (uVar6 & 0xff000000) << 8 | (uVar6 & 0xff0000) << 0x18 |
            (uVar6 & 0xff00) << 0x28 | uVar6 << 0x38;
    break;
  case 8:
    lVar3 = **(long **)(param_3 + 8);
    bVar8 = SBORROW8(0,lVar3);
    lVar4 = -lVar3;
    bVar7 = lVar4 == 0;
    if (lVar3 < 1) goto LAB_0042a290;
    goto LAB_0042a279;
  case 9:
    uVar6 = 1;
  }
  uVar2 = **(ulong **)(param_3 + 8);
  bVar8 = SBORROW8(uVar6,uVar2);
  lVar4 = uVar6 - uVar2;
  bVar7 = uVar6 == uVar2;
  if ((long)uVar2 <= (long)uVar6) {
LAB_0042a290:
    if (!bVar7 && bVar8 == lVar4 < 0) {
      return (ulong)(uint)(int)*(char *)(param_3 + 0x15);
    }
    if (*(ushort *)(param_3 + 0x10) < 2) {
      *(undefined1 *)(param_3 + 0x16) = 1;
      return (ulong)(uint)(int)*(char *)(param_3 + 0x12);
    }
    uVar6 = sqlite3VdbeRecordCompareWithSkip(param_1,param_2,param_3,1);
    return uVar6;
  }
LAB_0042a279:
  return (ulong)(uint)(int)*(char *)(param_3 + 0x14);
}

