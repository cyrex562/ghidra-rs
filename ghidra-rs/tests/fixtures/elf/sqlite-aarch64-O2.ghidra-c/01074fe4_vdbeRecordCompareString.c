
long vdbeRecordCompareString(int param_1,byte *param_2,long param_3)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  c_int cVar6;
  long lVar7;
  ulong uVar8;
  ulong local_28;
  
  bVar4 = param_2[1];
  uVar8 = (ulong)bVar4;
  if ((char)bVar4 < '\0') {
    bVar3 = param_2[2];
    if ((char)bVar3 < '\0') {
      if ((char)param_2[3] < 0) {
        sqlite3GetVarint(param_2 + 1,&local_28);
        uVar8 = local_28;
        if (local_28 >> 0x20 != 0) goto LAB_01075070;
      }
      else {
        uVar8 = (ulong)((bVar4 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_2[3]);
      }
    }
    else {
      uVar8 = (ulong)((bVar4 & 0x7f) << 7 | (uint)bVar3);
    }
  }
  if ((int)uVar8 < 0xc) {
LAB_01075070:
    return (long)*(char *)(param_3 + 0x14);
  }
  if ((uVar8 & 1) != 0) {
    uVar5 = (int)uVar8 - 0xcU >> 1;
    if (param_1 < (int)(uVar5 + *param_2)) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x14813,&DAT_01004379);
      *(undefined1 *)(param_3 + 0x13) = 0xb;
      return 0;
    }
    uVar2 = *(uint *)(*(long *)(param_3 + 8) + 0xc);
    uVar1 = uVar2;
    if ((int)uVar5 <= (int)uVar2) {
      uVar1 = uVar5;
    }
    cVar6 = memcmp(param_2 + *param_2,*(u8 **)(*(long *)(param_3 + 8) + 0x10),(long)(int)uVar1);
    if (0 < cVar6) {
      return (long)*(char *)(param_3 + 0x15);
    }
    if (cVar6 < 0) {
      return (long)*(char *)(param_3 + 0x14);
    }
    if (uVar5 == uVar2) {
      if (*(ushort *)(param_3 + 0x10) < 2) {
        *(undefined1 *)(param_3 + 0x16) = 1;
        return (long)*(char *)(param_3 + 0x12);
      }
      lVar7 = sqlite3VdbeRecordCompareWithSkip(param_1,param_2,param_3,1);
      return lVar7;
    }
    if ((int)uVar5 <= (int)uVar2) goto LAB_01075070;
  }
  return (long)*(char *)(param_3 + 0x15);
}

