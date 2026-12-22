
undefined8 btreeNext_constprop_0(byte *param_1)

{
  byte bVar1;
  short sVar2;
  undefined2 uVar3;
  uint uVar4;
  char *pcVar5;
  long lVar6;
  int iVar7;
  undefined8 uVar8;
  
  bVar1 = *param_1;
  if (bVar1 == 0) {
LAB_00454c30:
    sVar2 = *(short *)(param_1 + 0x56);
    pcVar5 = *(char **)(param_1 + 0x88);
    *(ushort *)(param_1 + 0x56) = sVar2 + 1U;
    if ((*pcVar5 == '\0') ||
       ((DAT_004d92f0 != (code *)0x0 && (iVar7 = (*DAT_004d92f0)(0x19c), iVar7 != 0)))) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1172f,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      return 0xb;
    }
    if ((ushort)(sVar2 + 1U) < *(ushort *)(pcVar5 + 0x18)) {
      if (pcVar5[8] == '\0') goto LAB_00454d82;
    }
    else {
      if (pcVar5[8] == '\0') {
        uVar4 = *(uint *)(*(long *)(pcVar5 + 0x50) + 8 + (ulong)(byte)pcVar5[9]);
        uVar8 = moveToChild(param_1,uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8
                                    | uVar4 << 0x18);
        if ((int)uVar8 != 0) {
          return uVar8;
        }
LAB_00454d82:
        uVar8 = moveToLeftmost(param_1);
        return uVar8;
      }
      do {
        bVar1 = param_1[0x54];
        if (bVar1 == 0) {
          *param_1 = 1;
          goto LAB_00454cf5;
        }
        param_1[1] = param_1[1] & 0xf9;
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        uVar3 = *(undefined2 *)(param_1 + (long)((char)bVar1 + -1) * 2 + 0x58);
        param_1[0x54] = bVar1 - 1;
        uVar8 = *(undefined8 *)(param_1 + (long)(char)(bVar1 - 1) * 8 + 0x90);
        *(undefined2 *)(param_1 + 0x56) = uVar3;
        lVar6 = *(long *)(param_1 + 0x88);
        *(undefined8 *)(param_1 + 0x88) = uVar8;
        sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar6 + 0x70));
      } while (*(ushort *)(*(long *)(param_1 + 0x88) + 0x18) <= *(ushort *)(param_1 + 0x56));
      if (*(char *)(*(long *)(param_1 + 0x88) + 1) != '\0') {
        uVar8 = sqlite3BtreeNext(param_1,0);
        return uVar8;
      }
    }
LAB_00454d04:
    uVar8 = 0;
  }
  else {
    if (bVar1 < 3) {
      if (bVar1 != 1) {
LAB_00454c1f:
        *param_1 = 0;
        if (*(int *)(param_1 + 4) < 1) goto LAB_00454c30;
        goto LAB_00454d04;
      }
    }
    else {
      uVar8 = btreeRestoreCursorPosition();
      if ((int)uVar8 != 0) {
        return uVar8;
      }
      if (*param_1 != 1) {
        if (*param_1 == 2) goto LAB_00454c1f;
        goto LAB_00454c30;
      }
    }
LAB_00454cf5:
    uVar8 = 0x65;
  }
  return uVar8;
}

