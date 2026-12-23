
ulonglong FUN_1400403f0(longlong param_1,byte *param_2,longlong *param_3)

{
  byte bVar1;
  byte bVar2;
  undefined8 *puVar3;
  longlong lVar4;
  longlong *plVar5;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  byte *pbVar9;
  ushort uVar10;
  ushort uVar11;
  uint uVar12;
  longlong lVar13;
  
  uVar6 = FUN_140046290(param_2);
  if ((int)uVar6 == 0x10) {
    *param_3 = 0;
    uVar8 = 0;
  }
  else {
    uVar8 = uVar6 & 0xffffffff;
    if ((int)uVar6 == 0) {
      lVar13 = 0;
      do {
        if (*(int *)(param_1 + 0x198) != 0) {
          return 0;
        }
        lVar7 = *(longlong *)(param_2 + 0x88);
        if (*(char *)(lVar7 + 8) == '\0') {
          uVar10 = *(ushort *)(lVar7 + 0x18);
          if (*(char *)(lVar7 + 1) == '\0') {
            lVar13 = lVar13 + (ulonglong)uVar10;
          }
        }
        else {
          lVar13 = lVar13 + (ulonglong)*(ushort *)(lVar7 + 0x18);
          do {
            bVar1 = param_2[0x54];
            if ((longlong)(char)bVar1 == 0) {
              *param_3 = lVar13;
              uVar6 = FUN_140046290(param_2);
              return uVar6;
            }
            param_2[0x46] = 0;
            param_2[0x47] = 0;
            param_2[1] = param_2[1] & 0xf9;
            *(undefined2 *)(param_2 + 0x56) =
                 *(undefined2 *)(param_2 + (longlong)(char)bVar1 * 2 + 0x56);
            param_2[0x54] = bVar1 - 1;
            *(undefined8 *)(param_2 + 0x88) =
                 *(undefined8 *)(param_2 + (longlong)(char)(bVar1 - 1) * 8 + 0x90);
            puVar3 = *(undefined8 **)(lVar7 + 0x70);
            if ((*(byte *)((longlong)puVar3 + 0x34) & 0x20) == 0) {
              FUN_1400208a0(puVar3);
            }
            else {
              lVar7 = puVar3[5];
              *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
              puVar3[4] = *(undefined8 *)(lVar7 + 0xa8);
              *(undefined8 **)(lVar7 + 0xa8) = puVar3;
              (**(code **)(**(longlong **)(lVar7 + 0x48) + 0x90))
                        (*(longlong **)(lVar7 + 0x48),
                         (ulonglong)(*(int *)(puVar3 + 6) - 1) * *(longlong *)(lVar7 + 0xc0),
                         puVar3[1]);
            }
            lVar7 = *(longlong *)(param_2 + 0x88);
            uVar10 = *(ushort *)(lVar7 + 0x18);
          } while (uVar10 <= *(ushort *)(param_2 + 0x56));
          *(ushort *)(param_2 + 0x56) = *(ushort *)(param_2 + 0x56) + 1;
        }
        uVar11 = *(ushort *)(param_2 + 0x56);
        bVar1 = param_2[0x54];
        if (uVar11 == uVar10) {
          if ('\x12' < (char)bVar1) {
LAB_140040671:
            FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                          0x11454);
            return 0xb;
          }
          lVar4 = *(longlong *)(lVar7 + 0x50);
          uVar6 = (ulonglong)*(byte *)(lVar7 + 9);
          uVar12 = (uint)*(byte *)(lVar4 + 10 + uVar6) << 8 |
                   (uint)*(byte *)(lVar4 + 8 + uVar6) << 0x18 |
                   (uint)*(byte *)(lVar4 + 9 + uVar6) << 0x10;
          pbVar9 = (byte *)(uVar6 + lVar4 + 0xb);
          uVar11 = uVar10;
        }
        else {
          if ('\x12' < (char)bVar1) goto LAB_140040671;
          lVar4 = *(longlong *)(lVar7 + 0x50);
          uVar6 = (ulonglong)
                  (*(ushort *)(lVar7 + 0x1a) &
                  CONCAT11(*(undefined1 *)(*(longlong *)(lVar7 + 0x60) + (ulonglong)uVar11 * 2),
                           *(undefined1 *)(*(longlong *)(lVar7 + 0x60) + 1 + (ulonglong)uVar11 * 2))
                  );
          uVar12 = (uint)*(byte *)(lVar4 + 2 + uVar6) << 8 |
                   (uint)*(byte *)(lVar4 + uVar6) << 0x18 |
                   (uint)*(byte *)(lVar4 + 1 + uVar6) << 0x10;
          pbVar9 = (byte *)(lVar4 + uVar6 + 3);
        }
        bVar2 = *pbVar9;
        plVar5 = *(longlong **)(param_2 + 0x20);
        param_2[0x46] = 0;
        param_2[0x47] = 0;
        param_2[1] = param_2[1] & 0xf9;
        *(ushort *)(param_2 + (longlong)(char)bVar1 * 2 + 0x58) = uVar11;
        *(longlong *)(param_2 + (longlong)(char)bVar1 * 8 + 0x90) = lVar7;
        param_2[0x56] = 0;
        param_2[0x57] = 0;
        param_2[0x54] = bVar1 + 1;
        uVar8 = FUN_1400464f0(plVar5,(ulonglong)(bVar2 | uVar12),(longlong *)(param_2 + 0x88),
                              (longlong)param_2,(uint)param_2[2]);
      } while ((int)uVar8 == 0);
      uVar8 = uVar8 & 0xffffffff;
    }
  }
  return uVar8;
}

