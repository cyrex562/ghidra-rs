
uint * FUN_14007bd30(char *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  short sVar1;
  longlong lVar2;
  uint *puVar3;
  byte *pbVar4;
  char cVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  byte bVar9;
  
LAB_14007bd44:
  do {
    for (; (*(ushort *)(param_1 + 5) & 0x210) != 0; param_1 = *(char **)(param_1 + 0x10)) {
    }
    cVar5 = *param_1;
    if (cVar5 == -0x51) {
      cVar5 = param_1[2];
    }
    switch(cVar5) {
    case -0x77:
      param_1 = *(char **)(param_1 + 0x20);
    case -0x50:
      param_1 = *(char **)(*(longlong *)(param_1 + 0x20) + 8);
      break;
    case -0x76:
    case -0x75:
    case -0x74:
    case -0x73:
    case -0x72:
    case -0x71:
    case -0x70:
    case -0x6f:
    case -0x6e:
    case -0x6d:
    case -0x6c:
    case -0x6b:
    case -0x6a:
    case -0x69:
    case -0x68:
    case -0x67:
    case -0x66:
    case -0x65:
    case -100:
    case -99:
    case -0x62:
    case -0x61:
    case -0x60:
    case -0x5f:
    case -0x5e:
    case -0x5d:
    case -0x5c:
    case -0x5b:
    case -0x59:
    case -0x57:
    case -0x56:
    case -0x55:
    case -0x54:
    case -0x53:
    case -0x52:
    case -0x51:
      goto switchD_14007bd73_caseD_8a;
    case -0x5a:
    case -0x58:
      lVar2 = *(longlong *)(param_1 + 0x40);
      if (lVar2 != 0) {
        sVar1 = *(short *)(param_1 + 0x30);
        if ((longlong)sVar1 < 0) {
          return &UINT_1400fbe44;
        }
        if (sVar1 < *(short *)(lVar2 + 0x36)) {
          return (uint *)(ulonglong)
                         *(byte *)(*(longlong *)(lVar2 + 8) + 0xc + (longlong)sVar1 * 0x18);
        }
        return &UINT_1400fbe44;
      }
      goto switchD_14007bd73_caseD_8a;
    case -0x4f:
      goto switchD_14007bd73_caseD_b1;
    default:
      if (cVar5 == '$') {
        pbVar4 = *(byte **)(param_1 + 8);
        bVar9 = *pbVar4;
        if (bVar9 == 0) {
          return (uint *)((longlong)&UINT_1400fbe40 + 3);
        }
        puVar8 = (uint *)CONCAT71((int7)((ulonglong)param_4 >> 8),0x43);
        uVar6 = 0;
        goto LAB_14007be24;
      }
switchD_14007bd73_caseD_8a:
      return (uint *)(ulonglong)(byte)param_1[1];
    }
  } while( true );
LAB_14007be24:
  pbVar4 = pbVar4 + 1;
  uVar7 = (uint)(byte)(&DAT_1400fd2b0)[bVar9] | uVar6 << 8;
  puVar3 = (uint *)CONCAT71((uint7)(uint3)uVar6,0x42);
  if ((int)uVar7 < 0x636c6f62) {
    if (uVar7 == 0x626c6f62) {
      puVar3 = (uint *)CONCAT71((uint7)(uint3)uVar6,0x41);
      if (((char)puVar8 != 'C') && (((uint)puVar8 & 0xff) != 0x45)) goto LAB_14007be86;
    }
    else if (uVar7 != 0x63686172) {
LAB_14007be86:
      puVar3 = (uint *)CONCAT71((int7)((ulonglong)puVar3 >> 8),0x45);
      if ((uVar7 != 0x646f7562 && (uVar7 != 0x666c6f61 && uVar7 != 0x7265616c) ||
           (char)puVar8 != 'C') &&
         (puVar3 = (uint *)((ulonglong)puVar8 & 0xffffffff),
         ((uint)(byte)(&DAT_1400fd2b0)[bVar9] | uVar6 << 8 & 0xffffff) == 0x696e74)) {
        return (uint *)CONCAT71((int7)((ulonglong)puVar3 >> 8),0x44);
      }
    }
  }
  else if ((uVar7 != 0x636c6f62) && (uVar7 != 0x74657874)) goto LAB_14007be86;
  bVar9 = *pbVar4;
  puVar8 = puVar3;
  uVar6 = uVar7;
  if (bVar9 == 0) {
    return puVar3;
  }
  goto LAB_14007be24;
switchD_14007bd73_caseD_b1:
  param_1 = *(char **)((longlong)*(short *)(param_1 + 0x30) * 0x20 +
                       *(longlong *)(*(longlong *)(*(longlong *)(param_1 + 0x10) + 0x20) + 0x20) + 8
                      );
  goto LAB_14007bd44;
}

