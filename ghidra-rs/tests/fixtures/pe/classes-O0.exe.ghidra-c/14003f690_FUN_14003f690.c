
longlong FUN_14003f690(longlong *param_1)

{
  byte bVar1;
  byte *pbVar2;
  byte *pbVar3;
  undefined4 uVar4;
  byte *pbVar5;
  longlong *plVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  longlong lVar9;
  ulonglong uVar10;
  longlong *plVar11;
  uint uVar12;
  longlong lVar13;
  longlong lVar14;
  
  pbVar2 = (byte *)*param_1;
  pbVar3 = (byte *)param_1[1];
  if ((pbVar2 != pbVar3) && (*pbVar2 == 0x53)) {
    pbVar5 = pbVar2 + 1;
    *param_1 = (longlong)pbVar5;
    if (pbVar3 != pbVar5) {
      bVar1 = *pbVar5;
      uVar12 = (uint)bVar1;
      if ((char)bVar1 < 'a') {
        if (uVar12 == 0x5f) {
          *param_1 = (longlong)(pbVar2 + 2);
          if ((longlong *)param_1[0x25] == (longlong *)param_1[0x26]) {
            return 0;
          }
          return *(longlong *)param_1[0x25];
        }
        if ((char)bVar1 < '0') {
          return 0;
        }
      }
      else if (bVar1 < 0x7b) {
        uVar4 = 0;
        if (0x12 < uVar12 - 0x61) {
          return 0;
        }
        lVar13 = (longlong)&switchD_14003f6f7::switchdataD_140068948 +
                 (longlong)(int)(&switchD_14003f6f7::switchdataD_140068948)[uVar12 - 0x61];
        switch(uVar12) {
        case 0x61:
          break;
        case 0x62:
          uVar4 = 1;
          break;
        default:
          return 0;
        case 100:
          uVar4 = 5;
          break;
        case 0x69:
          uVar4 = 3;
          break;
        case 0x6f:
          uVar4 = 4;
          break;
        case 0x73:
          uVar4 = 2;
        }
        *param_1 = (longlong)(pbVar2 + 2);
        plVar11 = (longlong *)param_1[0x266];
        lVar14 = plVar11[1];
        uVar10 = lVar14 - 0xfe0;
        plVar6 = plVar11;
        if (uVar10 < 0xfffffffffffff010) {
          uVar8 = 0x1000;
          plVar6 = malloc(0x1000);
          if (plVar6 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
            FUN_140005b00(uVar8,lVar14,uVar10,lVar13);
          }
          *plVar6 = (longlong)plVar11;
          plVar6[1] = 0;
          param_1[0x266] = (longlong)plVar6;
          lVar14 = 0;
        }
        plVar6[1] = lVar14 + 0x10;
        lVar9 = (longlong)plVar6 + lVar14 + 0x10;
        *(undefined2 *)(lVar14 + 0x18 + (longlong)plVar6) = 0x4030;
        *(byte *)(lVar14 + 0x1a + (longlong)plVar6) =
             *(byte *)(lVar14 + 0x1a + (longlong)plVar6) & 0xf0 | 5;
        *(undefined4 *)(lVar14 + 0x1c + (longlong)plVar6) = uVar4;
        *(undefined ***)(lVar14 + 0x10 + (longlong)plVar6) = &PTR_FUN_140066968;
        lVar13 = FUN_14004bb60(param_1,lVar9);
        if (lVar13 == lVar9) {
          return lVar9;
        }
        plVar11 = (longlong *)param_1[0x26];
        if (plVar11 == (longlong *)param_1[0x27]) {
          plVar6 = (longlong *)param_1[0x25];
          uVar10 = (longlong)plVar11 - (longlong)plVar6;
          if (plVar6 == param_1 + 0x28) {
            puVar7 = malloc(uVar10 * 2);
            if (puVar7 == (undefined8 *)0x0) goto LAB_14003f94a;
            FUN_140012980(puVar7,plVar6,uVar10);
            param_1[0x25] = (longlong)puVar7;
          }
          else {
            puVar7 = realloc(plVar6,uVar10 * 2);
            param_1[0x25] = (longlong)puVar7;
            if (puVar7 == (undefined8 *)0x0) {
LAB_14003f94a:
                    /* WARNING: Subroutine does not return */
              abort();
            }
          }
          plVar11 = (longlong *)((longlong)puVar7 + uVar10);
          param_1[0x27] = (longlong)(puVar7 + ((longlong)uVar10 >> 2));
        }
        param_1[0x26] = (longlong)(plVar11 + 1);
        *plVar11 = lVar13;
        return lVar13;
      }
      if ((byte)(bVar1 + 0xbf) < 0x1a || bVar1 < 0x3a) {
        lVar13 = 0;
        do {
          bVar1 = *pbVar5;
          if (((longlong)(char)bVar1 < 0x30) ||
             ((lVar14 = -0x30, 0x39 < bVar1 && (lVar14 = -0x37, 0x19 < (byte)(bVar1 + 0xbf)))))
          break;
          lVar13 = (longlong)(char)bVar1 + lVar13 * 0x24 + lVar14;
          pbVar5 = pbVar5 + 1;
          *param_1 = (longlong)pbVar5;
        } while (pbVar5 != pbVar3);
        if ((pbVar5 != pbVar3) && (*pbVar5 == 0x5f)) {
          *param_1 = (longlong)(pbVar5 + 1);
          if (lVar13 + 1U < (ulonglong)(param_1[0x26] - param_1[0x25] >> 3)) {
            return *(longlong *)(param_1[0x25] + 8 + lVar13 * 8);
          }
        }
      }
    }
  }
  return 0;
}

