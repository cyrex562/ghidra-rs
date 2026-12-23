
uint FUN_14002c390(longlong param_1,undefined8 param_2,undefined8 param_3,longlong *param_4)

{
  ushort uVar1;
  longlong *plVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong lVar5;
  uint uVar6;
  int iVar7;
  ulonglong uVar8;
  undefined4 *puVar9;
  ushort uVar10;
  uint uVar11;
  longlong lVar12;
  char cVar13;
  longlong *plVar14;
  uint *puVar15;
  longlong *plVar16;
  int iVar17;
  
  plVar2 = *(longlong **)(param_1 + 0x28);
  cVar13 = *(char *)((longlong)plVar2 + 0x15);
  if (cVar13 == '\x02') {
    if (*(uint *)(plVar2 + 6) != 0) {
      return *(uint *)(plVar2 + 6);
    }
    if ((plVar2[0x24] == 0) && (*(char *)((longlong)plVar2 + 9) != '\x02')) {
      lVar3 = *plVar2;
      lVar5 = plVar2[4];
      puVar9 = (undefined4 *)FUN_140002c10(0x200);
      if (puVar9 == (undefined4 *)0x0) {
        plVar2[8] = 0;
        return 7;
      }
      plVar14 = (longlong *)0x1fc;
      lVar12 = 0;
      FUN_1400d1de0((undefined1 (*) [16])(puVar9 + 1),0,0x1fc);
      *puVar9 = (int)lVar5;
      plVar2[8] = (longlong)puVar9;
      plVar16 = (longlong *)plVar2[10];
      if (*plVar16 == 0) {
        if (*(char *)((longlong)plVar2 + 9) == '\x04') {
          plVar16[6] = 0;
          plVar16[7] = 0;
          plVar16[4] = 0;
          plVar16[5] = 0;
          plVar16[2] = 0;
          plVar16[3] = 0;
          plVar16[1] = -0xfffffc08;
          *plVar16 = (longlong)&DAT_1400fe6d0;
          plVar16[8] = 0;
          plVar16[9] = 0;
        }
        else {
          if ((char)plVar2[2] == '\0') {
            iVar17 = 0;
            plVar16 = (longlong *)0x806;
          }
          else {
            plVar16 = (longlong *)0x100e;
            iVar17 = DAT_14011ca44;
          }
          uVar6 = FUN_140029990((longlong)plVar2);
          if (uVar6 == 0) {
            plVar14 = (longlong *)plVar2[10];
            lVar12 = plVar2[0x1b];
            plVar14[8] = 0;
            plVar14[9] = 0;
            plVar14[6] = 0;
            plVar14[7] = 0;
            plVar14[4] = 0;
            plVar14[5] = 0;
            plVar14[2] = 0;
            plVar14[3] = 0;
            *plVar14 = 0;
            plVar14[1] = 0;
            if (iVar17 != 0) {
              iVar7 = 0x3f8;
              if (0 < iVar17) {
                iVar7 = iVar17;
              }
              *(int *)(plVar14 + 1) = iVar7;
              *plVar14 = (longlong)&DAT_1400fe6d0;
              *(int *)((longlong)plVar14 + 0xc) = iVar17;
              *(int *)(plVar14 + 7) = (int)plVar16;
              plVar14[9] = lVar12;
              plVar14[8] = lVar3;
              goto LAB_14002c638;
            }
            uVar6 = (**(code **)(lVar3 + 0x28))(lVar3);
            param_4 = plVar16;
          }
          if (uVar6 != 0) goto LAB_14002c65a;
        }
      }
LAB_14002c638:
      *(undefined4 *)((longlong)plVar2 + 0x34) = 0;
      *(undefined1 *)(plVar2 + 3) = 0;
      plVar2[0xc] = 0;
      plVar2[0xd] = 0;
      uVar6 = FUN_140025cb0((longlong)plVar2,lVar12,plVar14,param_4);
      if (uVar6 != 0) {
LAB_14002c65a:
        FUN_140027dd0(plVar2[8]);
        plVar2[8] = 0;
        return uVar6;
      }
    }
    *(undefined1 *)((longlong)plVar2 + 0x15) = 3;
    cVar13 = '\x03';
  }
  uVar1 = *(ushort *)(param_1 + 0x34);
  uVar10 = uVar1;
  if ((uVar1 & 0x11) != 0) {
    uVar10 = uVar1 & 0xffef;
    *(ushort *)(param_1 + 0x34) = uVar10;
    if ((uVar1 & 1) != 0) {
      uVar10 = uVar10 ^ 3;
      *(ushort *)(param_1 + 0x34) = uVar10;
      plVar16 = *(longlong **)(param_1 + 0x18);
      *(undefined8 *)(param_1 + 0x40) = 0;
      lVar3 = *plVar16;
      *(longlong *)(param_1 + 0x38) = lVar3;
      if (lVar3 == 0) {
        plVar16[1] = param_1;
        if (*(char *)((longlong)plVar16 + 0x2c) != '\0') {
          *(undefined1 *)((longlong)plVar16 + 0x2d) = 1;
        }
      }
      else {
        *(longlong *)(lVar3 + 0x40) = param_1;
      }
      *plVar16 = param_1;
      if (((uVar1 & 8) == 0) && (plVar16[2] == 0)) {
        plVar16[2] = param_1;
      }
    }
  }
  puVar15 = (uint *)plVar2[8];
  if (puVar15 == (uint *)0x0) goto LAB_14002c4ae;
  uVar6 = *(uint *)(param_1 + 0x30) - 1;
  uVar8 = (ulonglong)uVar6;
  if (uVar6 < *puVar15) {
    do {
      uVar6 = puVar15[2];
      uVar11 = (uint)uVar8;
      if (uVar6 == 0) {
        if (*puVar15 < 0xf81) {
          if ((*(byte *)((longlong)puVar15 + (ulonglong)(uVar11 >> 3) + 0x10) >> (uVar11 & 7) & 1)
              != 0) goto LAB_14002c4ae;
        }
        else {
          uVar8 = (ulonglong)(uVar11 % 0x7c);
          uVar6 = puVar15[uVar8 + 4];
          if (uVar6 != 0) {
            goto LAB_14002c510;
          }
        }
        break;
      }
      uVar4 = uVar8 / uVar6;
      uVar8 = uVar8 % (ulonglong)uVar6;
      puVar15 = *(uint **)(puVar15 + uVar4 * 2 + 4);
    } while (puVar15 != (uint *)0x0);
  }
  goto LAB_14002c46a;
  while( true ) {
    uVar6 = (int)uVar8 + 1;
    if (uVar6 == 0x7c) {
      uVar6 = 0;
    }
    uVar8 = (ulonglong)uVar6;
    uVar6 = puVar15[uVar8 + 4];
    if (uVar6 == 0) break;
LAB_14002c510:
    if (uVar6 == uVar11 + 1) goto LAB_14002c4ae;
  }
LAB_14002c46a:
  if (*(uint *)((longlong)plVar2 + 0x24) < *(uint *)(param_1 + 0x30)) {
    uVar1 = uVar10 | 8;
    if (cVar13 == '\x04') {
      uVar1 = uVar10;
    }
    uVar10 = uVar1;
  }
  else {
    uVar6 = FUN_14002c690(param_1);
    if (uVar6 != 0) {
      return uVar6;
    }
    uVar10 = *(ushort *)(param_1 + 0x34);
  }
LAB_14002c4ae:
  *(ushort *)(param_1 + 0x34) = uVar10 | 4;
  if ((int)plVar2[0x10] < 1) {
    uVar6 = 0;
  }
  else {
    uVar6 = FUN_1400225b0(param_1);
  }
  if (*(uint *)(plVar2 + 4) < *(uint *)(param_1 + 0x30)) {
    *(uint *)(plVar2 + 4) = *(uint *)(param_1 + 0x30);
  }
  return uVar6;
}

