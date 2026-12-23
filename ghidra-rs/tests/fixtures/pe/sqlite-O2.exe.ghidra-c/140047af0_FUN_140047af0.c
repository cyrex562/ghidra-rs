
ulonglong FUN_140047af0(byte *param_1)

{
  byte *pbVar1;
  byte bVar2;
  short sVar3;
  ushort uVar4;
  uint uVar5;
  undefined8 *puVar6;
  longlong *plVar7;
  ulonglong uVar8;
  longlong lVar9;
  longlong lVar10;
  
  pbVar1 = param_1 + 0x88;
  while( true ) {
    bVar2 = *param_1;
    if (bVar2 != 0) {
      if (2 < bVar2) {
        uVar8 = FUN_140045e00(param_1);
        if ((int)uVar8 != 0) {
          return uVar8;
        }
        bVar2 = *param_1;
      }
      if (bVar2 == 2) {
        *param_1 = 0;
        if (*(int *)(param_1 + 4) < 0) {
          return 0;
        }
      }
      else if (bVar2 == 1) {
        return 0x65;
      }
    }
    lVar10 = *(longlong *)pbVar1;
    if (*(char *)(lVar10 + 8) == '\0') {
      bVar2 = param_1[0x54];
      lVar9 = (longlong)(char)bVar2;
      if (0x12 < lVar9) {
        FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                      0x11454);
        return 0xb;
      }
      uVar4 = *(ushort *)(param_1 + 0x56);
      uVar5 = *(uint *)(*(longlong *)(lVar10 + 0x50) +
                       (ulonglong)
                       (*(ushort *)(lVar10 + 0x1a) &
                       CONCAT11(*(undefined1 *)(*(longlong *)(lVar10 + 0x60) + (ulonglong)uVar4 * 2)
                                ,*(undefined1 *)
                                  (*(longlong *)(lVar10 + 0x60) + 1 + (ulonglong)uVar4 * 2))));
      plVar7 = *(longlong **)(param_1 + 0x20);
      param_1[0x46] = 0;
      param_1[0x47] = 0;
      param_1[1] = param_1[1] & 0xf9;
      *(ushort *)(param_1 + lVar9 * 2 + 0x58) = uVar4;
      *(longlong *)(param_1 + lVar9 * 8 + 0x90) = lVar10;
      param_1[0x56] = 0;
      param_1[0x57] = 0;
      param_1[0x54] = bVar2 + 1;
      uVar8 = FUN_1400464f0(plVar7,(ulonglong)
                                   (uVar5 >> 0x18 | (uVar5 & 0xff0000) >> 8 | (uVar5 & 0xff00) << 8
                                   | uVar5 << 0x18),(longlong *)pbVar1,(longlong)param_1,
                            (uint)param_1[2]);
      if ((int)uVar8 == 0) {
        uVar8 = FUN_1400472e0((longlong)param_1);
        return uVar8;
      }
      return uVar8;
    }
    sVar3 = *(short *)(param_1 + 0x56);
    if (sVar3 == 0) {
      do {
        bVar2 = param_1[0x54];
        if ((longlong)(char)bVar2 == 0) {
          *param_1 = 1;
          return 0x65;
        }
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        param_1[1] = param_1[1] & 0xf9;
        *(undefined2 *)(param_1 + 0x56) =
             *(undefined2 *)(param_1 + (longlong)(char)bVar2 * 2 + 0x56);
        lVar10 = *(longlong *)(param_1 + 0x88);
        param_1[0x54] = bVar2 - 1;
        *(undefined8 *)(param_1 + 0x88) =
             *(undefined8 *)(param_1 + (longlong)(char)(bVar2 - 1) * 8 + 0x90);
        puVar6 = *(undefined8 **)(lVar10 + 0x70);
        if ((*(byte *)((longlong)puVar6 + 0x34) & 0x20) == 0) {
          FUN_1400208a0(puVar6);
        }
        else {
          lVar10 = puVar6[5];
          *(int *)(lVar10 + 0x98) = *(int *)(lVar10 + 0x98) + -1;
          puVar6[4] = *(undefined8 *)(lVar10 + 0xa8);
          *(undefined8 **)(lVar10 + 0xa8) = puVar6;
          (**(code **)(**(longlong **)(lVar10 + 0x48) + 0x90))
                    (*(longlong **)(lVar10 + 0x48),
                     (ulonglong)(*(int *)(puVar6 + 6) - 1) * *(longlong *)(lVar10 + 0xc0),puVar6[1])
          ;
        }
        sVar3 = *(short *)(param_1 + 0x56);
      } while (sVar3 == 0);
      lVar10 = *(longlong *)pbVar1;
    }
    *(short *)(param_1 + 0x56) = sVar3 + -1;
    if (*(char *)(lVar10 + 1) == '\0') break;
    if (*(char *)(lVar10 + 8) != '\0') {
      return 0;
    }
    param_1[1] = param_1[1] & 0xf1;
    param_1[0x46] = 0;
    param_1[0x47] = 0;
  }
  return 0;
}

