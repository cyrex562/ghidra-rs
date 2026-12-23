
int sqlite3VdbeIdxRowid(undefined8 param_1,long param_2,ulong *param_3)

{
  byte *pbVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  byte *pbVar5;
  int iVar6;
  ulong uVar7;
  uint uVar8;
  uint uVar9;
  ulong local_a0 [7];
  undefined1 auStack_68 [8];
  ushort local_60;
  uint local_5c;
  byte *local_58;
  int local_48;
  undefined8 local_40;
  
  getCellInfo(param_2);
  local_58 = *(byte **)(param_2 + 0x38);
  uVar2 = *(uint *)(param_2 + 0x40);
  local_60 = 0;
  local_48 = 0;
  uVar8 = *(int *)(*(long *)(param_2 + 0x88) + 0x58) - (int)local_58;
  uVar9 = uVar8 & ((int)uVar8 >> 0x1f ^ 0xffffffffU);
  if ((int)(uint)*(ushort *)(param_2 + 0x44) <= (int)uVar8) {
    uVar9 = (uint)*(ushort *)(param_2 + 0x44);
  }
  local_40 = param_1;
  if (uVar9 < uVar2) {
    iVar6 = sqlite3VdbeMemFromBtree(param_2,0,uVar2,auStack_68);
    if (iVar6 != 0) {
      return iVar6;
    }
  }
  else {
    local_60 = 0x1010;
    local_5c = uVar2;
  }
  pbVar5 = local_58;
  bVar3 = *local_58;
  uVar7 = (ulong)bVar3;
  if ((char)bVar3 < '\0') {
    bVar4 = local_58[1];
    if (-1 < (char)bVar4) {
      uVar7 = (ulong)((bVar3 & 0x7f) << 7 | (uint)bVar4);
      goto LAB_01070724;
    }
    if (-1 < (char)local_58[2]) {
      uVar7 = (ulong)((bVar3 & 0x7f) << 0xe | (bVar4 & 0x7f) << 7 | (int)(char)local_58[2]);
      goto LAB_01070724;
    }
    sqlite3GetVarint(local_58,local_a0);
    uVar7 = local_a0[0];
    if (local_a0[0] >> 0x20 == 0) goto LAB_01070724;
    uVar9 = 0xffffffff;
  }
  else {
LAB_01070724:
    uVar9 = (uint)uVar7;
    if (uVar9 < 3) goto LAB_01070738;
  }
  uVar2 = local_5c;
  if (uVar9 <= local_5c) {
    pbVar1 = pbVar5 + (uVar9 - 1);
    bVar3 = *pbVar1;
    uVar7 = (ulong)bVar3;
    if ((char)bVar3 < '\0') {
      bVar4 = pbVar1[1];
      if ((char)bVar4 < '\0') {
        if ((char)pbVar1[2] < 0) {
          sqlite3GetVarint(pbVar1,local_a0);
          uVar8 = (uint)local_a0[0];
          if (local_a0[0] >> 0x20 != 0) {
            uVar8 = 0xffffffff;
          }
          uVar7 = (ulong)uVar8;
        }
        else {
          uVar7 = (ulong)((bVar3 & 0x7f) << 0xe | (bVar4 & 0x7f) << 7 | (int)(char)pbVar1[2]);
        }
      }
      else {
        uVar7 = (ulong)((bVar3 & 0x7f) << 7 | (uint)bVar4);
      }
    }
    if ((((int)uVar7 != 7) && (0xfffffff6 < (int)uVar7 - 10U)) &&
       (uVar9 + (byte)sqlite3SmallTypeSizes[uVar7] <= uVar2)) {
      sqlite3VdbeSerialGet(pbVar5 + (uVar2 - (byte)sqlite3SmallTypeSizes[uVar7]),uVar7,local_a0);
      *param_3 = local_a0[0];
      if ((local_60 & 0x2400) != 0 || local_48 != 0) {
        vdbeMemClear(auStack_68);
      }
      return 0;
    }
  }
LAB_01070738:
  if ((local_60 & 0x2400) != 0 || local_48 != 0) {
    vdbeMemClear(auStack_68);
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x148ae,&DAT_01004379);
  return 0xb;
}

