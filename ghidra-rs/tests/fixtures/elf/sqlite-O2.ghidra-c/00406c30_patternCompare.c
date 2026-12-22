
ulong patternCompare(byte *param_1,byte *param_2,byte *param_3,uint param_4)

{
  byte *pbVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;
  size_t sVar6;
  undefined8 extraout_RDX;
  uint uVar7;
  ulong uVar8;
  ulong uVar9;
  char cVar10;
  ulong uVar11;
  byte *pbVar12;
  uint uVar13;
  byte bVar14;
  byte *pbVar15;
  long in_FS_OFFSET;
  bool bVar16;
  byte *local_58;
  byte *local_50;
  char local_44;
  undefined1 local_43;
  undefined1 local_42;
  long local_40;
  
  pbVar15 = (byte *)0x0;
  uVar9 = (ulong)param_3[1];
  uVar5 = (ulong)*param_3;
  uVar11 = (ulong)param_3[3];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_58 = param_2;
  local_50 = param_1;
LAB_00406c6e:
  bVar14 = *local_50;
  if ((char)bVar14 < '\0') goto LAB_00406d72;
LAB_00406c7b:
  uVar8 = (ulong)bVar14;
  local_50 = local_50 + 1;
  do {
    uVar2 = (uint)uVar8;
    if (uVar2 == 0) {
      uVar5 = (ulong)(*local_58 != 0);
      goto LAB_00406cfc;
    }
    if (uVar2 == (uint)uVar5) {
      uVar8 = (ulong)((int)uVar9 != 0);
      break;
    }
    if (uVar2 == param_4) {
      if (param_3[2] == 0) {
        uVar2 = sqlite3Utf8Read(&local_50);
        uVar8 = (ulong)uVar2;
        if (uVar2 != 0) {
          bVar14 = *local_58;
          pbVar15 = local_50;
          goto joined_r0x00406d45;
        }
      }
      else {
        uVar2 = sqlite3Utf8Read(&local_58);
        if (uVar2 != 0) {
          uVar3 = sqlite3Utf8Read(&local_50);
          bVar16 = uVar3 == 0x5e;
          if (bVar16) {
            uVar3 = sqlite3Utf8Read();
          }
          uVar8 = 0;
          if (uVar3 == 0x5d) {
            uVar8 = (ulong)(uVar2 == 0x5d);
            uVar3 = sqlite3Utf8Read();
          }
          if (uVar3 != 0) {
            uVar13 = 0;
            while (uVar7 = (uint)uVar8, uVar3 != 0x5d) {
              if (((uVar3 == 0x2d) && (*local_50 != 0 && *local_50 != 0x5d)) && (uVar13 != 0)) {
                uVar3 = sqlite3Utf8Read();
                uVar7 = uVar7 | (uint)(uVar2 <= uVar3) &
                                (uint)CONCAT71((int7)((ulong)extraout_RDX >> 8),uVar13 <= uVar2);
                uVar13 = 0;
              }
              else {
                uVar7 = uVar7 | uVar2 == uVar3;
                uVar13 = uVar3;
              }
              uVar8 = (ulong)uVar7;
              uVar3 = sqlite3Utf8Read();
              if (uVar3 == 0) goto LAB_00406cf7;
            }
            if (bVar16 != uVar7) goto LAB_00406d60;
          }
        }
      }
LAB_00406cf7:
      uVar5 = 1;
      goto LAB_00406cfc;
    }
    bVar14 = *local_58;
joined_r0x00406d45:
    if ((char)bVar14 < '\0') {
      uVar2 = sqlite3Utf8Read(&local_58);
      if ((uint)uVar8 != uVar2) goto LAB_00406cbf;
    }
    else {
      local_58 = local_58 + 1;
      uVar2 = (uint)bVar14;
      if ((uint)uVar8 != uVar2) {
LAB_00406cbf:
        if ((((char)uVar11 == '\0') ||
            (sqlite3UpperToLower[uVar8 & 0xff] != sqlite3UpperToLower[(byte)uVar2])) ||
           (0x7f < ((uint)uVar8 | uVar2))) {
          if ((((uint)uVar8 != (uint)uVar9) || (uVar2 == 0)) || (local_50 == pbVar15))
          goto LAB_00406cf7;
          goto LAB_00406c6e;
        }
      }
    }
LAB_00406d60:
    bVar14 = *local_50;
    if (-1 < (char)bVar14) goto LAB_00406c7b;
LAB_00406d72:
    uVar2 = sqlite3Utf8Read(&local_50);
    uVar8 = (ulong)uVar2;
  } while( true );
LAB_00406e90:
  bVar14 = *local_50;
  if ((char)bVar14 < '\0') goto LAB_00406ee3;
LAB_00406e9e:
  uVar2 = (uint)bVar14;
  local_50 = local_50 + 1;
  do {
    cVar10 = (char)uVar11;
    if (uVar2 != (uint)uVar5) {
      if ((uVar2 == (uint)uVar9) && ((char)uVar8 != '\0')) {
LAB_00406eb6:
        iVar4 = sqlite3Utf8Read(&local_58);
        if (iVar4 == 0) goto LAB_00406ec2;
        goto LAB_00406e90;
      }
      uVar5 = 0;
      if (uVar2 == 0) goto LAB_00406cfc;
      if (uVar2 == param_4) {
        if (param_3[2] != 0) {
          pbVar15 = local_50 + -1;
          pbVar12 = local_58;
          bVar14 = *local_58;
          goto LAB_0040703d;
        }
        uVar2 = sqlite3Utf8Read(&local_50);
        if (uVar2 == 0) goto LAB_00406ec2;
      }
      pbVar12 = local_50;
      pbVar15 = local_58;
      if (0x80 < uVar2) break;
      local_43 = 0;
      uVar3 = uVar2;
      if (cVar10 != '\0') {
        local_42 = 0;
        uVar3 = uVar2 & ~((byte)sqlite3CtypeMap[(int)uVar2] & 0x20);
        local_43 = sqlite3UpperToLower[(int)uVar2];
      }
      local_44 = (char)uVar3;
      goto LAB_00406f58;
    }
    if ((uint)uVar5 == (uint)uVar9) goto LAB_00406eb6;
    bVar14 = *local_50;
    if (-1 < (char)bVar14) goto LAB_00406e9e;
LAB_00406ee3:
    uVar2 = sqlite3Utf8Read(&local_50);
  } while( true );
  while( true ) {
    uVar3 = sqlite3Utf8Read(&local_58);
    pbVar15 = local_58;
    if (uVar3 == 0) goto LAB_00406ec2;
    if ((uVar2 == uVar3) &&
       (uVar5 = patternCompare(local_50,local_58,param_3,param_4), (int)uVar5 != 1)) break;
LAB_00406fc3:
    bVar14 = *pbVar15;
    if (-1 < (char)bVar14) {
      pbVar15 = pbVar15 + 1;
      local_58 = pbVar15;
      if (bVar14 == 0) goto LAB_00406ec2;
      goto LAB_00406fc3;
    }
  }
  goto LAB_00406cfc;
  while( true ) {
    pbVar15 = pbVar15 + sVar6 + 1;
    uVar5 = patternCompare(pbVar12,pbVar15,param_3,param_4);
    if ((int)uVar5 != 1) break;
LAB_00406f58:
    sVar6 = strcspn((char *)pbVar15,&local_44);
    if (pbVar15[sVar6] == 0) goto LAB_00406ec2;
  }
  goto LAB_00406cfc;
LAB_0040703d:
  if (bVar14 != 0) {
    uVar5 = patternCompare(pbVar15,pbVar12,param_3,param_4);
    if ((int)uVar5 != 1) goto LAB_00406cfc;
    pbVar1 = pbVar12 + 1;
    if ((bVar14 < 0xc0) || ((*pbVar1 & 0xc0) != 0x80)) {
      pbVar12 = pbVar12 + 1;
      bVar14 = *pbVar1;
    }
    else {
      pbVar1 = pbVar12 + 2;
      do {
        pbVar12 = pbVar1;
        bVar14 = *pbVar12;
        pbVar1 = pbVar12 + 1;
      } while ((bVar14 & 0xc0) == 0x80);
    }
    goto LAB_0040703d;
  }
LAB_00406ec2:
  uVar5 = 2;
LAB_00406cfc:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

