
void FUN_140056710(longlong *param_1,uint param_2,undefined8 *param_3,undefined **param_4)

{
  ushort uVar1;
  longlong lVar2;
  ulonglong *puVar3;
  byte bVar4;
  undefined2 uVar5;
  int iVar6;
  int iVar7;
  uint *puVar8;
  undefined8 uVar9;
  char *pcVar10;
  char *pcVar11;
  undefined7 extraout_var;
  undefined1 (*pauVar12) [16];
  ulonglong *puVar13;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  undefined8 *puVar14;
  undefined8 *puVar15;
  int *piVar16;
  undefined6 extraout_var_02;
  int *piVar17;
  ulonglong uVar18;
  char *pcVar19;
  longlong lVar20;
  longlong lVar21;
  ulonglong uVar22;
  undefined1 uVar23;
  char cVar24;
  undefined *puVar25;
  uint *puVar26;
  uint uVar27;
  int iVar28;
  char *pcVar29;
  longlong *plVar30;
  byte *pbVar31;
  undefined4 uVar32;
  ulonglong uVar33;
  char *pcVar34;
  longlong *plVar35;
  longlong local_a8;
  undefined8 uStack_a0;
  char *local_90;
  longlong local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  
  lVar2 = *param_1;
  uVar33 = (ulonglong)param_2;
  switch(uVar33) {
  case 0:
    *(undefined1 *)((longlong)param_4 + 0x10b) = 1;
    break;
  case 1:
    *(undefined1 *)((longlong)param_4 + 0x10b) = 2;
    break;
  case 2:
    FUN_140059390((ulonglong *)param_4);
    break;
  case 3:
    FUN_140059990((longlong *)param_4,*(int *)(lVar2 + -0x10));
    break;
  case 4:
    *(undefined4 *)(lVar2 + 0x20) = 7;
    break;
  case 5:
  case 6:
  case 7:
  case 0x59:
  case 0x5b:
  case 0x140:
    *(uint *)(lVar2 + 8) = (uint)*(ushort *)(lVar2 + 2);
    break;
  case 8:
  case 9:
    FUN_140059be0((longlong *)param_4,(uint)*(ushort *)(lVar2 + -0x16));
    break;
  case 10:
    FUN_140059d40((longlong *)param_4,0,(undefined8 *)(lVar2 + 8));
    break;
  case 0xb:
    FUN_140059d40((longlong *)param_4,1,(undefined8 *)(lVar2 + 8));
    break;
  case 0xc:
    FUN_140059d40((longlong *)param_4,2,(undefined8 *)(lVar2 + 8));
    break;
  case 0xd:
    FUN_140059fa0((longlong *)param_4,(longlong *)(lVar2 + -0x10),(longlong *)(lVar2 + 8),
                  *(int *)(lVar2 + -0x58),0,0,*(int *)(lVar2 + -0x28));
    break;
  case 0xe:
    puVar25 = *param_4;
    *(char *)((longlong)param_4 + 0x24) = *(char *)((longlong)param_4 + 0x24) + '\x01';
    piVar16 = (int *)(puVar25 + 0x1a0);
    *piVar16 = *piVar16 + 1;
    *(undefined2 *)(puVar25 + 0x1a4) = 0;
    break;
  case 0xf:
  case 0x12:
  case 0x15:
  case 0x2f:
  case 0x31:
  case 0x3e:
  case 0x48:
  case 0x51:
  case 0x62:
  case 0xf1:
    *(undefined4 *)(lVar2 + 0x20) = 0;
    break;
  case 0x10:
    *(undefined4 *)(lVar2 + -0x28) = 1;
    break;
  case 0x11:
    *(uint *)(lVar2 + 8) = (uint)((*param_4)[0xc5] == '\0');
    break;
  case 0x13:
    FUN_14005a7e0(param_4,(longlong *)(lVar2 + -0x28),(longlong *)(lVar2 + -0x10),
                  *(uint *)(lVar2 + 8),(byte *)0x0);
    break;
  case 0x14:
    FUN_14005a7e0(param_4,(longlong *)0x0,(longlong *)0x0,0,*(byte **)(lVar2 + 8));
    goto LAB_140058bdc;
  case 0x16:
    *(uint *)(lVar2 + -0x28) = *(uint *)(lVar2 + -0x28) | *(uint *)(lVar2 + 8);
    break;
  case 0x17:
    pbVar31 = *(byte **)(lVar2 + 8);
    if (pbVar31 == (byte *)0x0 || *(int *)(lVar2 + 0x10) != 5) {
LAB_1400591db:
      *(undefined4 *)(lVar2 + -0x10) = 0;
      FUN_1400117e0((longlong *)param_4);
    }
    else {
      bVar4 = *pbVar31;
      cVar24 = '\0';
      if ((ulonglong)bVar4 == 0) {
        pcVar19 = "rowid";
LAB_1400591ba:
        if (cVar24 != (&DAT_1400fd2b0)[(byte)*pcVar19]) goto LAB_1400591db;
      }
      else {
        if ((bVar4 & 0xdf) != 0x52) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "rowid";
LAB_1400591b7:
          cVar24 = *pcVar10;
          goto LAB_1400591ba;
        }
        bVar4 = pbVar31[1];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "owid";
          goto LAB_1400591ba;
        }
        if ((bVar4 & 0xdf) != 0x4f) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "owid";
          goto LAB_1400591b7;
        }
        bVar4 = pbVar31[2];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "wid";
          goto LAB_1400591ba;
        }
        if ((bVar4 & 0xdf) != 0x57) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "wid";
          goto LAB_1400591b7;
        }
        bVar4 = pbVar31[3];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "id";
          goto LAB_1400591ba;
        }
        if ((bVar4 & 0xdf) != 0x49) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "id";
          goto LAB_1400591b7;
        }
        bVar4 = pbVar31[4];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "d";
          goto LAB_1400591ba;
        }
        if ((bVar4 & 0xdf) != 0x44) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "d";
          goto LAB_1400591b7;
        }
      }
      *(undefined4 *)(lVar2 + -0x10) = 0x280;
    }
    break;
  case 0x18:
    pbVar31 = *(byte **)(lVar2 + 8);
    if (pbVar31 == (byte *)0x0 || *(int *)(lVar2 + 0x10) != 6) {
LAB_140059233:
      FUN_1400117e0((longlong *)param_4);
      uVar32 = 0;
    }
    else {
      bVar4 = *pbVar31;
      cVar24 = '\0';
      if ((ulonglong)bVar4 == 0) {
        pcVar19 = "strict";
LAB_140059219:
        uVar32 = 0x10000;
        if (cVar24 != (&DAT_1400fd2b0)[(byte)*pcVar19]) goto LAB_140059233;
      }
      else {
        if ((bVar4 & 0xdf) != 0x53) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "strict";
LAB_140059216:
          cVar24 = *pcVar10;
          goto LAB_140059219;
        }
        bVar4 = pbVar31[1];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "trict";
          goto LAB_140059219;
        }
        if ((bVar4 & 0xdf) != 0x54) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "trict";
          goto LAB_140059216;
        }
        bVar4 = pbVar31[2];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "rict";
          goto LAB_140059219;
        }
        if ((bVar4 & 0xdf) != 0x52) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "rict";
          goto LAB_140059216;
        }
        bVar4 = pbVar31[3];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "ict";
          goto LAB_140059219;
        }
        if ((bVar4 & 0xdf) != 0x49) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "ict";
          goto LAB_140059216;
        }
        bVar4 = pbVar31[4];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "ct";
          goto LAB_140059219;
        }
        if ((bVar4 & 0xdf) != 0x43) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "ct";
          goto LAB_140059216;
        }
        bVar4 = pbVar31[5];
        if ((ulonglong)bVar4 == 0) {
          pcVar19 = "t";
          goto LAB_140059219;
        }
        uVar32 = 0x10000;
        if ((bVar4 & 0xdf) != 0x54) {
          pcVar10 = &DAT_1400fd2b0 + bVar4;
          pcVar19 = "t";
          goto LAB_140059216;
        }
      }
    }
    *(undefined4 *)(lVar2 + 8) = uVar32;
    break;
  case 0x19:
    local_88 = *(undefined8 *)(lVar2 + -0x10);
    uStack_80 = *(undefined8 *)(lVar2 + -8);
    local_a8 = *(longlong *)(lVar2 + 8);
    uStack_a0 = *(undefined8 *)(lVar2 + 0x10);
    FUN_14005b500((longlong *)param_4,&local_88,&local_a8);
    break;
  case 0x1a:
  case 0x41:
  case 0x68:
    *(undefined4 *)(lVar2 + 0x28) = 0;
    *(undefined8 *)(lVar2 + 0x20) = 0;
    break;
  case 0x1b:
    *(int *)(lVar2 + -0x38) =
         (*(int *)(lVar2 + 8) + *(int *)(lVar2 + 0x10)) - *(int *)(lVar2 + -0x40);
    break;
  case 0x1c:
    *(int *)(lVar2 + -0x68) =
         (*(int *)(lVar2 + 8) + *(int *)(lVar2 + 0x10)) - *(int *)(lVar2 + -0x70);
    break;
  case 0x1d:
    *(int *)(lVar2 + -8) = (*(int *)(lVar2 + 8) - *(int *)(lVar2 + -0x10)) + *(int *)(lVar2 + 0x10);
    break;
  case 0x1e:
    *(undefined8 *)(lVar2 + 0x20) = *param_3;
    break;
  case 0x1f:
    uVar9 = param_3[1];
    *(undefined8 *)(lVar2 + 0x20) = *param_3;
    *(undefined8 *)(lVar2 + 0x28) = uVar9;
    break;
  case 0x20:
  case 0x43:
    puVar25 = *(undefined **)(lVar2 + 0x10);
    param_4[0xc] = *(undefined **)(lVar2 + 8);
    param_4[0xd] = puVar25;
    break;
  case 0x21:
    puVar25 = *(undefined **)(lVar2 + 8);
    lVar20 = *(longlong *)(lVar2 + -0x10);
    iVar6 = *(int *)(lVar2 + -8) + (int)lVar20;
    goto LAB_140058c0b;
  case 0x22:
    puVar25 = *(undefined **)(lVar2 + -0x10);
    lVar20 = *(longlong *)(lVar2 + -0x28) + 1;
    iVar6 = (int)*(undefined8 *)(lVar2 + 8);
    goto LAB_140058c0b;
  case 0x23:
    puVar25 = *(undefined **)(lVar2 + 8);
    lVar20 = *(longlong *)(lVar2 + -0x28);
    iVar6 = *(int *)(lVar2 + -8) + (int)*(undefined8 *)(lVar2 + -0x10);
LAB_140058c0b:
    FUN_14005bfa0((longlong *)param_4,puVar25,lVar20,iVar6);
    break;
  case 0x24:
    puVar15 = FUN_14005c270((longlong *)param_4,0xac,*(char **)(lVar2 + 8),(char *)0x0);
    FUN_14005bfa0((longlong *)param_4,(undefined *)puVar15,*(longlong *)(lVar2 + -0x28),
                  *(int *)(lVar2 + -8) + (int)*(undefined8 *)(lVar2 + -0x10));
    break;
  case 0x25:
    local_88 = *(undefined8 *)(lVar2 + 8);
    uStack_80 = *(undefined8 *)(lVar2 + 0x10);
    puVar15 = FUN_14005c360((longlong *)param_4,0x74,&local_88);
    if (puVar15 != (undefined8 *)0x0) {
      FUN_14005c4e0((undefined1 *)puVar15);
    }
    FUN_14005bfa0((longlong *)param_4,(undefined *)puVar15,*(longlong *)(lVar2 + 8),
                  *(int *)(lVar2 + 0x10) + (int)*(longlong *)(lVar2 + 8));
    break;
  case 0x26:
    FUN_14005c590((longlong)param_4,*(uint *)(lVar2 + 8));
    break;
  case 0x27:
    iVar6 = *(int *)(lVar2 + -0x28);
    iVar28 = *(int *)(lVar2 + -0x10);
    iVar7 = *(int *)(lVar2 + 8);
    puVar8 = (uint *)0x0;
    goto LAB_1400587a5;
  case 0x28:
    iVar6 = *(int *)(lVar2 + 8);
    puVar8 = (uint *)0x0;
    goto LAB_140058779;
  case 0x29:
    lVar20 = *(longlong *)(lVar2 + -0x28);
    pcVar19 = *(char **)(lVar2 + -0x10);
    pbVar31 = *(byte **)(lVar2 + 8);
    goto LAB_140058012;
  case 0x2a:
    FUN_14005e0f0((longlong *)param_4,(uint *)0x0,(undefined8 *)(lVar2 + -0x28),
                  *(uint **)(lVar2 + -0x10),(short)*(undefined4 *)(lVar2 + 8));
    break;
  case 0x2b:
    puVar25 = param_4[0x27];
    goto joined_r0x000140058630;
  case 0x2c:
    FUN_14005e700((ulonglong *)param_4,(undefined8 *)(lVar2 + 8));
    break;
  case 0x2d:
    FUN_14005e9a0((longlong *)param_4,*(char **)(lVar2 + -0x10),(undefined8 *)0x0);
    break;
  case 0x2e:
    FUN_14005e9a0((longlong *)param_4,*(char **)(lVar2 + -0x28),(undefined8 *)(lVar2 + 8));
    break;
  case 0x30:
  case 0x60:
    *(undefined4 *)(lVar2 + 8) = 1;
    break;
  case 0x32:
    *(uint *)(lVar2 + -0x10) =
         ~*(uint *)(lVar2 + 0xc) & *(uint *)(lVar2 + -0x10) | *(uint *)(lVar2 + 8);
    break;
  case 0x33:
    *(undefined8 *)(lVar2 + -0x10) = 0;
    break;
  case 0x34:
    *(undefined8 *)(lVar2 + -0x28) = 0;
    break;
  case 0x35:
    *(undefined4 *)(lVar2 + -0x28) = *(undefined4 *)(lVar2 + 8);
    *(undefined4 *)(lVar2 + -0x24) = 0xff;
    break;
  case 0x36:
    *(int *)(lVar2 + -0x28) = *(int *)(lVar2 + 8) << 8;
    *(undefined4 *)(lVar2 + -0x24) = 0xff00;
    break;
  case 0x37:
    *(undefined4 *)(lVar2 + -0x10) = 8;
    break;
  case 0x38:
    *(undefined4 *)(lVar2 + -0x10) = 9;
    break;
  case 0x39:
    *(undefined4 *)(lVar2 + 8) = 10;
    break;
  case 0x3a:
    *(undefined4 *)(lVar2 + 8) = 7;
    break;
  case 0x3b:
  case 0x40:
    *(undefined4 *)(lVar2 + -0x10) = 0;
    break;
  case 0x3c:
    *(undefined4 *)(lVar2 + -0x28) = 0;
    break;
  case 0x3d:
  case 0x4c:
  case 0xab:
    *(undefined4 *)(lVar2 + -0x10) = *(undefined4 *)(lVar2 + 8);
    break;
  case 0x3f:
  case 0x50:
  case 0xd5:
  case 0xd8:
  case 0xf2:
    *(undefined4 *)(lVar2 + -0x10) = 1;
    break;
  case 0x42:
    *(undefined4 *)(param_4 + 0xd) = 0;
    break;
  case 0x44:
    puVar8 = *(uint **)(lVar2 + -0x40);
    iVar28 = *(int *)(lVar2 + 8);
    iVar7 = *(int *)(lVar2 + -0x28);
    iVar6 = 0;
LAB_1400587a5:
    FUN_14005c610((ulonglong *)param_4,puVar8,iVar28,iVar7,iVar6);
    break;
  case 0x45:
    puVar8 = *(uint **)(lVar2 + -0x28);
    iVar6 = *(int *)(lVar2 + 8);
LAB_140058779:
    FUN_14005c9f0((ulonglong *)param_4,(undefined8 *)0x0,(undefined8 *)0x0,(int *)0x0,puVar8,iVar6,0
                  ,(char *)0x0,0,0,1);
    break;
  case 0x46:
    lVar20 = *(longlong *)(lVar2 + -0x40);
    pcVar19 = *(char **)(lVar2 + -0x28);
    pbVar31 = *(byte **)(lVar2 + -0x10);
LAB_140058012:
    FUN_14005df80((longlong *)param_4,pcVar19,lVar20,pbVar31);
    break;
  case 0x47:
    FUN_14005e0f0((longlong *)param_4,*(uint **)(lVar2 + -0x88),(undefined8 *)(lVar2 + -0x40),
                  *(uint **)(lVar2 + -0x28),(short)*(undefined4 *)(lVar2 + -0x10));
    puVar25 = param_4[0x27];
joined_r0x000140058630:
    if (((puVar25 != (undefined *)0x0) && (puVar25[0x3f] == '\0')) &&
       (*(longlong *)(puVar25 + 0x48) != 0)) {
      *(char *)(*(longlong *)(puVar25 + 0x48) + 0x2c) = (char)*(undefined4 *)(lVar2 + 8);
    }
    break;
  case 0x49:
  case 0x4b:
    *(undefined4 *)(lVar2 + 0x20) = 0xb;
    break;
  case 0x4a:
    *(undefined4 *)(lVar2 + -0x28) = *(undefined4 *)(lVar2 + 8);
    break;
  case 0x4d:
    *(undefined4 *)(lVar2 + 8) = 4;
    break;
  case 0x4e:
  case 0xac:
    *(undefined4 *)(lVar2 + 8) = 5;
    break;
  case 0x4f:
    piVar16 = *(int **)(lVar2 + 8);
    iVar6 = *(int *)(lVar2 + -0x10);
    uVar27 = 0;
    goto LAB_140056cc1;
  case 0x52:
    FUN_14005f6b0(param_4,(longlong *)(lVar2 + -0xb8),(longlong *)(lVar2 + -0x58),
                  (longlong *)(lVar2 + -0x40),*(int **)(lVar2 + -0x28),*(undefined8 **)(lVar2 + 8),
                  *(int *)(lVar2 + -0xa0),*(int *)(lVar2 + -0x70));
    break;
  case 0x53:
    piVar16 = *(int **)(lVar2 + 8);
    iVar6 = *(int *)(lVar2 + -0x10);
    uVar27 = 1;
LAB_140056cc1:
    FUN_14005ec40(param_4,piVar16,uVar27,iVar6);
    break;
  case 0x54:
    uStack_80 = 0;
    local_78 = 0;
    uStack_70 = 0;
    local_68 = 0;
    local_88 = 9;
    FUN_14005fa20(param_4,*(byte **)(lVar2 + 8),(byte *)&local_88,(ulonglong)param_4);
LAB_140058bdc:
    if (*(undefined8 **)(lVar2 + 8) != (undefined8 *)0x0) {
      FUN_140050200((longlong)*param_4,*(undefined8 **)(lVar2 + 8),1);
    }
    break;
  case 0x55:
    lVar20 = *(longlong *)(lVar2 + 8);
    FUN_140061c80((longlong *)param_4,lVar20,*(int **)(lVar2 + -0x10));
    *(longlong *)(lVar2 + -0x28) = lVar20;
    break;
  case 0x56:
    lVar20 = *(longlong *)(lVar2 + 8);
    FUN_140061c80((longlong *)param_4,lVar20,*(int **)(lVar2 + -0x10));
    *(longlong *)(lVar2 + -0x40) = lVar20;
    break;
  case 0x57:
    lVar20 = *(longlong *)(lVar2 + 8);
    if (lVar20 != 0) {
      FUN_140061cc0((longlong *)param_4,lVar20);
    }
    *(longlong *)(lVar2 + 8) = lVar20;
    break;
  case 0x58:
    puVar15 = *(undefined8 **)(lVar2 + -0x28);
    puVar14 = *(undefined8 **)(lVar2 + 8);
    if (puVar14 == (undefined8 *)0x0) {
LAB_140058d18:
      if (puVar15 != (undefined8 *)0x0) {
        FUN_140050200((longlong)*param_4,puVar15,1);
      }
      puVar14 = (undefined8 *)0x0;
    }
    else {
      if (puVar14[10] != 0) {
        uStack_80 = (ulonglong)uStack_80._4_4_ << 0x20;
        FUN_140061cc0((longlong *)param_4,(longlong)puVar14);
        piVar16 = FUN_140061da0((longlong *)param_4,(int *)0x0,(longlong *)0x0,(longlong *)0x0,
                                &local_88,puVar14,(char *)0x0,(ulonglong *)0x0);
        puVar14 = FUN_140061fe0((longlong *)param_4,(undefined8 *)0x0,(undefined8 *)piVar16,0,0,0,0,
                                0,0);
        if (puVar14 == (undefined8 *)0x0) goto LAB_140058d18;
      }
      *(undefined1 *)puVar14 = *(undefined1 *)(lVar2 + -0x10);
      puVar14[10] = puVar15;
      if (puVar15 != (undefined8 *)0x0) {
        *(byte *)((longlong)puVar15 + 5) = *(byte *)((longlong)puVar15 + 5) & 0xfb;
      }
      *(byte *)((longlong)puVar14 + 5) = *(byte *)((longlong)puVar14 + 5) & 0xfb;
      if (*(int *)(lVar2 + -0x10) != 0x86) {
        *(undefined1 *)((longlong)param_4 + 0x22) = 1;
        *(undefined8 **)(lVar2 + -0x28) = puVar14;
        break;
      }
    }
    *(undefined8 **)(lVar2 + -0x28) = puVar14;
    break;
  case 0x5a:
    *(undefined4 *)(lVar2 + -0x10) = 0x86;
    break;
  case 0x5c:
    puVar15 = FUN_140061fe0((longlong *)param_4,*(undefined8 **)(lVar2 + -0x88),
                            *(undefined8 **)(lVar2 + -0x70),*(undefined8 *)(lVar2 + -0x58),
                            *(undefined8 *)(lVar2 + -0x40),*(undefined8 *)(lVar2 + -0x28),
                            *(undefined8 *)(lVar2 + -0x10),*(undefined4 *)(lVar2 + -0xa0),
                            *(undefined8 *)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0xb8) = puVar15;
    break;
  case 0x5d:
    puVar15 = FUN_140061fe0((longlong *)param_4,*(undefined8 **)(lVar2 + -0xa0),
                            *(undefined8 **)(lVar2 + -0x88),*(undefined8 *)(lVar2 + -0x70),
                            *(undefined8 *)(lVar2 + -0x58),*(undefined8 *)(lVar2 + -0x40),
                            *(undefined8 *)(lVar2 + -0x10),*(undefined4 *)(lVar2 + -0xb8),
                            *(undefined8 *)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0xd0) = puVar15;
    if (puVar15 == (undefined8 *)0x0) {
      if (*(ulonglong **)(lVar2 + -0x28) != (ulonglong *)0x0) {
        puVar25 = *param_4;
        puVar13 = *(ulonglong **)(lVar2 + -0x28);
        do {
          puVar3 = (ulonglong *)puVar13[8];
          FUN_14004ff90((longlong)puVar25,puVar13);
          puVar13 = puVar3;
        } while (puVar3 != (ulonglong *)0x0);
      }
    }
    else {
      puVar15[0xf] = *(undefined8 *)(lVar2 + -0x28);
    }
    break;
  case 0x5e:
    puVar15 = FUN_140061fe0((longlong *)param_4,*(undefined8 **)(lVar2 + -0x10),(undefined8 *)0x0,0,
                            0,0,0,0x200,0);
    *(undefined8 **)(lVar2 + -0x40) = puVar15;
    break;
  case 0x5f:
    puVar15 = *(undefined8 **)(lVar2 + -0x58);
    puVar14 = FUN_140061fe0((longlong *)param_4,*(undefined8 **)(lVar2 + -0x10),(undefined8 *)0x0,0,
                            0,0,0,0x600,0);
    if (puVar15 != (undefined8 *)0x0) {
      *(byte *)((longlong)puVar15 + 5) = *(byte *)((longlong)puVar15 + 5) & 0xfb;
    }
    if (puVar14 != (undefined8 *)0x0) {
      *(undefined1 *)puVar14 = 0x86;
      puVar14[10] = puVar15;
      puVar15 = puVar14;
    }
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    break;
  case 0x61:
    *(undefined4 *)(lVar2 + 8) = 2;
    break;
  case 99:
  case 0x69:
  case 0x6c:
  case 0x84:
  case 0x8e:
  case 0xe5:
  case 0xe8:
  case 0xed:
    *(undefined8 *)(lVar2 + 0x20) = 0;
    break;
  case 100:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x58),*(char **)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x58) = piVar16;
    if (*(int *)(lVar2 + 0x10) != 0) {
      FUN_140062220((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + 8),1);
      piVar16 = *(int **)(lVar2 + -0x58);
    }
    FUN_140062380((longlong *)param_4,piVar16,*(longlong *)(lVar2 + -0x40),
                  (int)*(undefined8 *)(lVar2 + -0x10));
    break;
  case 0x65:
    pcVar19 = (char *)FUN_140062460((longlong)*param_4,0xb3,(byte *)0x0);
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x28),pcVar19);
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0x66:
    pcVar19 = (char *)FUN_14005c270((longlong *)param_4,0xb3,(char *)0x0,(char *)0x0);
    pcVar10 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + -0x28),1);
    pcVar19 = (char *)FUN_14005c270((longlong *)param_4,0x8c,pcVar10,pcVar19);
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x58),pcVar19);
    goto LAB_14005908e;
  case 0x67:
  case 0x72:
  case 0xfd:
  case 0xfe:
    *(undefined8 *)(lVar2 + -0x10) = *(undefined8 *)(lVar2 + 8);
    *(undefined8 *)(lVar2 + -8) = *(undefined8 *)(lVar2 + 0x10);
    break;
  case 0x6a:
    piVar16 = *(int **)(lVar2 + 8);
    *(int **)(lVar2 + -0x10) = piVar16;
    if (piVar16 != (int *)0x0) {
      lVar20 = (longlong)*piVar16;
      if (1 < lVar20) {
        uVar18 = lVar20 + 1;
        piVar17 = piVar16 + lVar20 * 0x1c + -0xb;
        do {
          *(char *)piVar17 = (char)piVar17[-0x1c];
          piVar17 = piVar17 + -0x1c;
          uVar18 = uVar18 - 1;
        } while (2 < uVar18);
      }
      *(undefined1 *)(piVar16 + 0x11) = 0;
    }
    break;
  case 0x6b:
    piVar16 = *(int **)(lVar2 + -0x10);
    if ((piVar16 != (int *)0x0) && (0 < (longlong)*piVar16)) {
      *(undefined1 *)(piVar16 + (longlong)*piVar16 * 0x1c + -0xb) = *(undefined1 *)(lVar2 + 8);
    }
    break;
  case 0x6d:
    piVar16 = FUN_140061da0((longlong *)param_4,*(int **)(lVar2 + -0x88),(longlong *)(lVar2 + -0x70)
                            ,(longlong *)(lVar2 + -0x58),(undefined8 *)(lVar2 + -0x40),
                            (undefined8 *)0x0,*(char **)(lVar2 + -0x10),*(ulonglong **)(lVar2 + 8));
    *(int **)(lVar2 + -0x88) = piVar16;
    FUN_1400626e0((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + -0x28));
    break;
  case 0x6e:
    piVar16 = FUN_140061da0((longlong *)param_4,*(int **)(lVar2 + -0xb8),(longlong *)(lVar2 + -0xa0)
                            ,(longlong *)(lVar2 + -0x88),(undefined8 *)(lVar2 + -0x28),
                            (undefined8 *)0x0,*(char **)(lVar2 + -0x10),*(ulonglong **)(lVar2 + 8));
    *(int **)(lVar2 + -0xb8) = piVar16;
    FUN_1400627d0((longlong *)param_4,piVar16,*(int **)(lVar2 + -0x58));
    break;
  case 0x6f:
    piVar16 = *(int **)(lVar2 + -0x88);
    puVar15 = *(undefined8 **)(lVar2 + -0x58);
    pcVar19 = *(char **)(lVar2 + -0x10);
    puVar13 = *(ulonglong **)(lVar2 + 8);
    goto LAB_140058dc7;
  case 0x70:
    if ((((*(int **)(lVar2 + -0x88) == (int *)0x0) && (*(int *)(lVar2 + -0x20) == 0)) &&
        (*(longlong *)(lVar2 + -0x10) == 0)) && (*(longlong *)(lVar2 + 8) == 0)) {
      *(undefined8 *)(lVar2 + -0x88) = *(undefined8 *)(lVar2 + -0x58);
      break;
    }
    puVar8 = *(uint **)(lVar2 + -0x58);
    uVar18 = (ulonglong)*puVar8;
    if (uVar18 == 1) {
      piVar16 = FUN_140061da0((longlong *)param_4,*(int **)(lVar2 + -0x88),(longlong *)0x0,
                              (longlong *)0x0,(undefined8 *)(lVar2 + -0x28),(undefined8 *)0x0,
                              *(char **)(lVar2 + -0x10),*(ulonglong **)(lVar2 + 8));
      *(int **)(lVar2 + -0x88) = piVar16;
      if (piVar16 != (int *)0x0) {
        lVar21 = (longlong)*piVar16;
        lVar20 = *(longlong *)(lVar2 + -0x58);
        uVar9 = *(undefined8 *)(lVar20 + 0x18);
        *(undefined8 *)(piVar16 + lVar21 * 0x1c + -0x18) = *(undefined8 *)(lVar20 + 0x10);
        *(undefined8 *)(piVar16 + lVar21 * 0x1c + -0x18 + 2) = uVar9;
        *(undefined8 *)(piVar16 + lVar21 * 0x1c + -0x10) = *(undefined8 *)(lVar20 + 0x30);
        if ((*(byte *)(lVar20 + 0x48) & 4) != 0) {
          *(undefined8 *)(piVar16 + lVar21 * 0x1c + -2) = *(undefined8 *)(lVar20 + 0x68);
          *(undefined8 *)(lVar20 + 0x68) = 0;
          *(byte *)(lVar20 + 0x48) = *(byte *)(lVar20 + 0x48) & 0xfb;
          *(byte *)(piVar16 + lVar21 * 0x1c + -10) = *(byte *)(piVar16 + lVar21 * 0x1c + -10) | 4;
        }
        *(undefined8 *)(lVar20 + 0x30) = 0;
        *(undefined8 *)(lVar20 + 0x10) = 0;
        *(undefined8 *)(lVar20 + 0x18) = 0;
      }
      FUN_1400504b0((longlong)*param_4,*(int **)(lVar2 + -0x58));
      break;
    }
    if (1 < (int)*puVar8) {
      uVar22 = uVar18 + 1;
      puVar26 = puVar8 + uVar18 * 0x1c + -0xb;
      do {
        *(char *)puVar26 = (char)puVar26[-0x1c];
        puVar26 = puVar26 + -0x1c;
        uVar22 = uVar22 - 1;
      } while (2 < uVar22);
    }
    *(undefined1 *)(puVar8 + 0x11) = 0;
    puVar15 = FUN_140061fe0((longlong *)param_4,(undefined8 *)0x0,*(undefined8 **)(lVar2 + -0x58),0,
                            0,0,0,0x800,0);
    piVar16 = *(int **)(lVar2 + -0x88);
    pcVar19 = *(char **)(lVar2 + -0x10);
    puVar13 = *(ulonglong **)(lVar2 + 8);
LAB_140058dc7:
    piVar16 = FUN_140061da0((longlong *)param_4,piVar16,(longlong *)0x0,(longlong *)0x0,
                            (undefined8 *)(lVar2 + -0x28),puVar15,pcVar19,puVar13);
    *(int **)(lVar2 + -0x88) = piVar16;
    break;
  case 0x71:
  case 0x7f:
    *(undefined8 *)(lVar2 + 0x20) = 0;
    *(undefined4 *)(lVar2 + 0x28) = 0;
    break;
  case 0x73:
    puVar15 = (undefined8 *)(lVar2 + 8);
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,puVar15,(undefined8 *)0x0);
    if (piVar16 != (int *)0x0 && 1 < *(byte *)((longlong)param_4 + 0x10c)) {
      FUN_140062b10((longlong *)param_4,*(undefined8 *)(piVar16 + 6),puVar15);
    }
    *puVar15 = piVar16;
    break;
  case 0x74:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x28),
                            (undefined8 *)(lVar2 + 8));
    if (piVar16 != (int *)0x0 && 1 < *(byte *)((longlong)param_4 + 0x10c)) {
      FUN_140062b10((longlong *)param_4,*(undefined8 *)(piVar16 + 6),(undefined8 *)(lVar2 + 8));
    }
    *(undefined8 *)(lVar2 + -0x28) = piVar16;
    break;
  case 0x75:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + 8),
                            (undefined8 *)0x0);
    *(int **)(lVar2 + 8) = piVar16;
    break;
  case 0x76:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x28),
                            (undefined8 *)(lVar2 + 8));
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0x77:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x58),
                            (undefined8 *)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x58) = piVar16;
    if (piVar16 != (int *)0x0) {
      pbVar31 = FUN_140062b90((longlong)*param_4,(undefined8 *)(lVar2 + 8));
      *(byte **)(*(longlong *)(lVar2 + -0x58) + 0x20) = pbVar31;
    }
    break;
  case 0x78:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x28),
                            (undefined8 *)0x0);
    *(int **)(lVar2 + -0x28) = piVar16;
    if (piVar16 != (int *)0x0) {
      pbVar31 = FUN_140062b90((longlong)*param_4,(undefined8 *)(lVar2 + 8));
      *(byte **)(*(longlong *)(lVar2 + -0x28) + 0x20) = pbVar31;
    }
    break;
  case 0x79:
  case 0x89:
  case 0x114:
    *(undefined4 *)(lVar2 + 8) = 1;
    break;
  case 0x7a:
    bVar4 = FUN_140062c50((longlong *)param_4,(longlong *)(lVar2 + -0x10),(longlong *)0x0,
                          (longlong *)0x0);
    *(int *)(lVar2 + -0x10) = (int)CONCAT71(extraout_var,bVar4);
    break;
  case 0x7b:
    bVar4 = FUN_140062c50((longlong *)param_4,(longlong *)(lVar2 + -0x28),
                          (longlong *)(lVar2 + -0x10),(longlong *)0x0);
    *(int *)(lVar2 + -0x28) = (int)CONCAT71(extraout_var_01,bVar4);
    break;
  case 0x7c:
    bVar4 = FUN_140062c50((longlong *)param_4,(longlong *)(lVar2 + -0x40),
                          (longlong *)(lVar2 + -0x28),(longlong *)(lVar2 + -0x10));
    *(int *)(lVar2 + -0x40) = (int)CONCAT71(extraout_var_00,bVar4);
    break;
  case 0x7d:
  case 0x91:
  case 0x98:
  case 0x9a:
  case 0xe1:
  case 0xf6:
  case 0x108:
  case 0x11b:
  case 0x14c:
    goto switchD_140056752_caseD_7d;
  case 0x7e:
  case 0x83:
  case 0x90:
  case 0x92:
  case 0x97:
  case 0x99:
  case 0xa4:
  case 0xad:
  case 0xe2:
  case 0xe4:
  case 0xf7:
  case 0x107:
  case 0x11a:
    *(undefined8 *)(lVar2 + 0x20) = 0;
    break;
  case 0x80:
    *(undefined8 *)(lVar2 + -0x28) = *(undefined8 *)(lVar2 + 8);
    *(undefined8 *)(lVar2 + -0x20) = *(undefined8 *)(lVar2 + 0x10);
    break;
  case 0x81:
    *(undefined8 *)(lVar2 + -0x10) = 0;
    *(undefined4 *)(lVar2 + -8) = 1;
    break;
  case 0x82:
  case 0x150:
    *(undefined8 *)(lVar2 + -0x40) = *(undefined8 *)(lVar2 + -0x10);
    break;
  case 0x85:
  case 0x8f:
    goto switchD_140056752_caseD_85;
  case 0x86:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x58),*(char **)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x58) = piVar16;
    if (piVar16 == (int *)0x0) break;
    iVar6 = *(int *)(lVar2 + 8);
    lVar20 = (longlong)*piVar16;
    iVar28 = 0;
    if (*(int *)(lVar2 + -0x10) != -1) {
      iVar28 = *(int *)(lVar2 + -0x10);
    }
    *(char *)(piVar16 + lVar20 * 8 + -2) = (char)iVar28;
    goto joined_r0x0001400587ec;
  case 0x87:
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x28) = piVar16;
    if (piVar16 == (int *)0x0) break;
    iVar6 = *(int *)(lVar2 + 8);
    lVar20 = (longlong)*piVar16;
    iVar28 = 0;
    if (*(int *)(lVar2 + -0x10) != -1) {
      iVar28 = *(int *)(lVar2 + -0x10);
    }
    *(char *)(piVar16 + lVar20 * 8 + -2) = (char)iVar28;
joined_r0x0001400587ec:
    if ((iVar6 != -1) &&
       (*(byte *)(piVar16 + lVar20 * 8 + -1) = *(byte *)(piVar16 + lVar20 * 8 + -1) | 0x20,
       iVar28 != iVar6)) {
      *(byte *)(piVar16 + lVar20 * 8 + -2) = (byte)iVar28 | 2;
    }
    break;
  case 0x88:
  case 0xd4:
  case 0xd7:
    *(undefined4 *)(lVar2 + 8) = 0;
    break;
  case 0x8a:
  case 0x8d:
    *(undefined4 *)(lVar2 + 0x20) = 0xffffffff;
    break;
  case 0x8b:
    *(undefined4 *)(lVar2 + -0x10) = 0;
    break;
  case 0x8c:
    *(undefined4 *)(lVar2 + -0x10) = 1;
    break;
  case 0x93:
    puVar15 = FUN_14005c270((longlong *)param_4,0x93,*(char **)(lVar2 + 8),(char *)0x0);
    *(undefined8 **)(lVar2 + -0x10) = puVar15;
    break;
  case 0x94:
    pcVar10 = *(char **)(lVar2 + -0x28);
    pcVar19 = *(char **)(lVar2 + 8);
    goto LAB_1400587ff;
  case 0x95:
    pcVar19 = *(char **)(lVar2 + -0x28);
    pcVar10 = *(char **)(lVar2 + 8);
LAB_1400587ff:
    puVar15 = FUN_14005c270((longlong *)param_4,0x93,pcVar10,pcVar19);
    *(undefined8 **)(lVar2 + -0x40) = puVar15;
    break;
  case 0x96:
    FUN_1400626e0((longlong *)param_4,*(int **)(lVar2 + -0x28),(undefined8 *)(lVar2 + -0x10));
    FUN_140062f30(param_4,*(uint **)(lVar2 + -0x28),*(uint **)(lVar2 + 8));
    break;
  case 0x9b:
    FUN_140063ee0((longlong *)param_4,*(int **)(lVar2 + 8));
    *(undefined8 *)(lVar2 + -0x10) = 0;
    break;
  case 0x9c:
    FUN_140063ee0((longlong *)param_4,*(int **)(lVar2 + 8));
    *(undefined8 *)(lVar2 + -0x40) = *(undefined8 *)(lVar2 + -0x28);
    break;
  case 0x9d:
    FUN_1400626e0((longlong *)param_4,*(int **)(lVar2 + -0x70),(undefined8 *)(lVar2 + -0x58));
    if ((*(int **)(lVar2 + -0x28) != (int *)0x0) &&
       (*(int *)(*param_4 + 0x90) < **(int **)(lVar2 + -0x28))) {
      FUN_1400117e0((longlong *)param_4);
    }
    puVar8 = (uint *)FUN_140064140((longlong *)param_4,*(int **)(lVar2 + -0x70),
                                   *(int **)(lVar2 + -0x10));
    *(uint **)(lVar2 + -0x70) = puVar8;
    FUN_140064240(param_4,puVar8,*(uint **)(lVar2 + -0x28),*(uint **)(lVar2 + 8),
                  *(uint *)(lVar2 + -0x88),0);
    break;
  case 0x9e:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x58),*(char **)(lVar2 + 8));
    *(int **)(lVar2 + -0x58) = piVar16;
    FUN_140062220((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + -0x28),1);
    break;
  case 0x9f:
    piVar16 = FUN_140066620((longlong *)param_4,*(int **)(lVar2 + -0x88),
                            *(ulonglong **)(lVar2 + -0x40),*(char **)(lVar2 + 8));
    *(int **)(lVar2 + -0x88) = piVar16;
    break;
  case 0xa0:
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + 8));
    FUN_140062220((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + -0x28),1);
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0xa1:
    piVar16 = FUN_140066620((longlong *)param_4,(int *)0x0,*(ulonglong **)(lVar2 + -0x40),
                            *(char **)(lVar2 + 8));
    *(int **)(lVar2 + -0x58) = piVar16;
    break;
  case 0xa2:
    piVar16 = *(int **)(lVar2 + -0x40);
    pbVar31 = *(byte **)(lVar2 + -0x10);
    puVar13 = *(ulonglong **)(lVar2 + -0x28);
    uVar27 = *(uint *)(lVar2 + -0x70);
    plVar35 = *(longlong **)(lVar2 + 8);
    goto LAB_1400586a7;
  case 0xa3:
    piVar16 = *(int **)(lVar2 + -0x58);
    puVar13 = *(ulonglong **)(lVar2 + -0x40);
    uVar27 = *(uint *)(lVar2 + -0x88);
    plVar35 = (longlong *)0x0;
    pbVar31 = (byte *)0x0;
LAB_1400586a7:
    FUN_140066820(param_4,piVar16,pbVar31,puVar13,uVar27,plVar35);
    break;
  case 0xa5:
    *(undefined8 *)(lVar2 + -0x10) = 0;
  case 0xaa:
    FUN_140063ee0((longlong *)param_4,*(int **)(lVar2 + 8));
    break;
  case 0xa6:
    puVar15 = FUN_140068690((longlong)*param_4,*(int **)(lVar2 + -0xb8),*(char **)(lVar2 + -0x88),
                            *(int **)(lVar2 + -0x28),*(char **)(lVar2 + -0x10),
                            *(undefined8 **)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0x100) = puVar15;
    break;
  case 0xa7:
    puVar15 = FUN_140068690((longlong)*param_4,*(int **)(lVar2 + -0x70),*(char **)(lVar2 + -0x40),
                            (int *)0x0,(char *)0x0,*(undefined8 **)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0xb8) = puVar15;
    break;
  case 0xa8:
    piVar16 = (int *)FUN_140068690((longlong)*param_4,(int *)0x0,(char *)0x0,(int *)0x0,(char *)0x0,
                                   (undefined8 *)0x0);
    goto LAB_14005908e;
  case 0xa9:
    puVar15 = FUN_140068690((longlong)*param_4,(int *)0x0,(char *)0x0,*(int **)(lVar2 + -0x28),
                            *(char **)(lVar2 + -0x10),(undefined8 *)0x0);
    *(undefined8 **)(lVar2 + -0xa0) = puVar15;
    break;
  case 0xae:
  case 0xb1:
  case 0xe9:
  case 0xee:
    *(undefined8 *)(lVar2 + -0x28) = *(undefined8 *)(lVar2 + -0x10);
    break;
  case 0xaf:
    puVar13 = FUN_140068770((longlong *)param_4,*(ulonglong **)(lVar2 + -0x28),
                            (undefined8 *)(lVar2 + 8));
    *(ulonglong **)(lVar2 + -0x28) = puVar13;
    break;
  case 0xb0:
    puVar13 = FUN_140068770((longlong *)param_4,(ulonglong *)0x0,(undefined8 *)(lVar2 + 8));
    *(ulonglong **)(lVar2 + 8) = puVar13;
    break;
  case 0xb2:
  case 0xb3:
    local_88 = *(undefined8 *)(lVar2 + 8);
    uStack_80 = *(undefined8 *)(lVar2 + 0x10);
    uVar23 = 0x3b;
    goto LAB_1400568ff;
  case 0xb4:
    pcVar19 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + -0x28),1);
    pcVar10 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + 8),1);
    if (1 < *(byte *)((longlong)param_4 + 0x10c)) {
      FUN_140062b10((longlong *)param_4,pcVar10,(undefined8 *)(lVar2 + 8));
      FUN_140062b10((longlong *)param_4,pcVar19,(undefined8 *)(lVar2 + -0x28));
    }
    puVar15 = FUN_14005c270((longlong *)param_4,0x8c,pcVar19,pcVar10);
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    break;
  case 0xb5:
    local_90 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + -0x58),1);
    pcVar19 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + -0x28),1);
    pcVar10 = (char *)FUN_140062560((longlong)*param_4,0x3b,(undefined8 *)(lVar2 + 8),1);
    pcVar11 = (char *)FUN_14005c270((longlong *)param_4,0x8c,pcVar19,pcVar10);
    if (1 < *(byte *)((longlong)param_4 + 0x10c)) {
      FUN_140062b10((longlong *)param_4,pcVar10,(undefined8 *)(lVar2 + 8));
      FUN_140062b10((longlong *)param_4,pcVar19,(undefined8 *)(lVar2 + -0x28));
    }
    puVar15 = FUN_14005c270((longlong *)param_4,0x8c,local_90,pcVar11);
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    break;
  case 0xb6:
  case 0xb7:
    uVar23 = (undefined1)*(undefined2 *)(lVar2 + 2);
    local_88 = *(undefined8 *)(lVar2 + 8);
    uStack_80 = *(undefined8 *)(lVar2 + 0x10);
LAB_1400568ff:
    puVar15 = FUN_14005c360((longlong *)param_4,uVar23,&local_88);
    *(undefined8 **)(lVar2 + 8) = puVar15;
    break;
  case 0xb8:
    uVar9 = FUN_140062560((longlong)*param_4,0x9a,(undefined8 *)(lVar2 + 8),1);
    *(undefined8 *)(lVar2 + 8) = uVar9;
    break;
  case 0xb9:
    plVar35 = (longlong *)(lVar2 + 8);
    if ((**(char **)(lVar2 + 8) == '#') && (0xf5 < (byte)((*(char **)(lVar2 + 8))[1] - 0x3aU))) {
      local_88 = *plVar35;
      uStack_80 = *(undefined8 *)(lVar2 + 0x10);
      if (*(char *)((longlong)param_4 + 0x1e) == '\0') {
        FUN_1400117e0((longlong *)param_4);
        *plVar35 = 0;
      }
      else {
        puVar15 = FUN_14005c270((longlong *)param_4,0xaf,(char *)0x0,(char *)0x0);
        *plVar35 = (longlong)puVar15;
        if (puVar15 != (undefined8 *)0x0) {
          FUN_14004f7b0((byte *)(local_88 + 1),(uint *)((longlong)puVar15 + 0x2c));
        }
      }
    }
    else {
      uVar27 = *(uint *)(lVar2 + 0x10);
      local_88 = *plVar35;
      uStack_80 = *(undefined8 *)(lVar2 + 0x10);
      puVar15 = FUN_14005c360((longlong *)param_4,0x9b,&local_88);
      *(undefined8 **)(lVar2 + 8) = puVar15;
      FUN_1400689e0((longlong *)param_4,(longlong)puVar15,(ulonglong)uVar27);
    }
    break;
  case 0xba:
    lVar20 = FUN_140068cf0((longlong *)param_4,*(longlong *)(lVar2 + -0x28),
                           (undefined8 *)(lVar2 + 8),1);
    *(longlong *)(lVar2 + -0x28) = lVar20;
    break;
  case 0xbb:
    lVar20 = FUN_140062560((longlong)*param_4,0x24,(undefined8 *)(lVar2 + -0x10),1);
    *(longlong *)(lVar2 + -0x70) = lVar20;
    FUN_140068d30((longlong)*param_4,lVar20,*(char **)(lVar2 + -0x40),(char *)0x0);
    break;
  case 0xbc:
    piVar16 = (int *)FUN_140068db0((longlong *)param_4,*(int **)(lVar2 + -0x10),
                                   (undefined8 *)(lVar2 + -0x58),*(int *)(lVar2 + -0x28));
    goto LAB_14005908e;
  case 0xbd:
    lVar20 = FUN_140068db0((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x40),0);
    *(longlong *)(lVar2 + -0x40) = lVar20;
    break;
  case 0xbe:
    uVar18 = FUN_140068db0((longlong *)param_4,*(int **)(lVar2 + -0x28),
                           (undefined8 *)(lVar2 + -0x70),*(int *)(lVar2 + -0x40));
    FUN_140068e90((longlong *)param_4,uVar18,*(ulonglong **)(lVar2 + 8));
    *(ulonglong *)(lVar2 + -0x70) = uVar18;
    break;
  case 0xbf:
    uVar18 = FUN_140068db0((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x58),0);
    FUN_140068e90((longlong *)param_4,uVar18,*(ulonglong **)(lVar2 + 8));
    *(ulonglong *)(lVar2 + -0x58) = uVar18;
    break;
  case 0xc0:
    lVar20 = FUN_140068db0((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + 8),0);
    *(longlong *)(lVar2 + 8) = lVar20;
    break;
  case 0xc1:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x40),*(char **)(lVar2 + -0x10));
    puVar15 = FUN_14005c270((longlong *)param_4,0xb0,(char *)0x0,(char *)0x0);
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    if (puVar15 == (undefined8 *)0x0) {
      if (piVar16 != (int *)0x0) {
        FUN_140055d40((longlong)*param_4,piVar16);
      }
    }
    else {
      puVar15[4] = piVar16;
      if (*piVar16 != 0) {
        puVar8 = (uint *)(*(longlong *)(lVar2 + -0x58) + 4);
        *puVar8 = *puVar8 | *(uint *)(*(longlong *)(piVar16 + 2) + 4) & 0x200104;
      }
    }
    break;
  case 0xc2:
    pcVar19 = FUN_140068ef0((longlong *)param_4,*(char **)(lVar2 + -0x28),*(char **)(lVar2 + 8));
    *(char **)(lVar2 + -0x28) = pcVar19;
    break;
  case 0xc3:
  case 0xc4:
  case 0xc5:
  case 0xc6:
  case 199:
  case 200:
  case 0xc9:
    uVar23 = (undefined1)*(undefined2 *)(lVar2 + -0x16);
    pcVar10 = *(char **)(lVar2 + -0x28);
    pcVar19 = *(char **)(lVar2 + 8);
    goto LAB_14005678e;
  case 0xca:
    *(undefined8 *)(lVar2 + -0x10) = *(undefined8 *)(lVar2 + 8);
    *(undefined8 *)(lVar2 + -8) = *(undefined8 *)(lVar2 + 0x10);
    *(byte *)(lVar2 + -5) = *(byte *)(lVar2 + -5) | 0x80;
    break;
  case 0xcb:
    uVar27 = *(uint *)(lVar2 + -8);
    *(uint *)(lVar2 + -8) = uVar27 & 0x7fffffff;
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + 8));
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + -0x28));
    pcVar19 = (char *)FUN_140068db0((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + -0x10),0);
    *(char **)(lVar2 + -0x28) = pcVar19;
    if ((int)uVar27 < 0) {
      pcVar19 = (char *)FUN_14005c270((longlong *)param_4,0x13,pcVar19,(char *)0x0);
      *(char **)(lVar2 + -0x28) = pcVar19;
    }
    goto joined_r0x0001400583e2;
  case 0xcc:
    uVar27 = *(uint *)(lVar2 + -0x38);
    *(uint *)(lVar2 + -0x38) = uVar27 & 0x7fffffff;
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + -0x28));
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + -0x58));
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + 8));
    pcVar19 = (char *)FUN_140068db0((longlong *)param_4,piVar16,(undefined8 *)(lVar2 + -0x40),0);
    *(char **)(lVar2 + -0x58) = pcVar19;
    if ((int)uVar27 < 0) {
      pcVar19 = (char *)FUN_14005c270((longlong *)param_4,0x13,pcVar19,(char *)0x0);
      *(char **)(lVar2 + -0x58) = pcVar19;
    }
joined_r0x0001400583e2:
    if (pcVar19 != (char *)0x0) {
      pcVar19[4] = pcVar19[4] | 0x80;
    }
    break;
  case 0xcd:
    bVar4 = (byte)*(undefined2 *)(lVar2 + 2);
    pcVar19 = *(char **)(lVar2 + -0x10);
    goto LAB_140057aed;
  case 0xce:
    pcVar10 = *(char **)(lVar2 + -0x28);
    uVar23 = 0x33;
    pcVar19 = (char *)0x0;
LAB_14005678e:
    puVar15 = FUN_14005c270((longlong *)param_4,uVar23,pcVar10,pcVar19);
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    break;
  case 0xcf:
    puVar15 = FUN_14005c270((longlong *)param_4,0x2d,*(char **)(lVar2 + -0x28),*(char **)(lVar2 + 8)
                           );
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    FUN_1400690c0((longlong *)param_4,*(char **)(lVar2 + 8),(undefined1 *)puVar15,0x32);
    break;
  case 0xd0:
    puVar15 = FUN_14005c270((longlong *)param_4,0xaa,*(char **)(lVar2 + -0x40),*(char **)(lVar2 + 8)
                           );
    *(undefined8 **)(lVar2 + -0x40) = puVar15;
    FUN_1400690c0((longlong *)param_4,*(char **)(lVar2 + 8),(undefined1 *)puVar15,0x33);
    break;
  case 0xd1:
  case 0xd2:
    bVar4 = (byte)*(undefined2 *)(lVar2 + -0x16);
    goto LAB_140057ae9;
  case 0xd3:
    bVar4 = *(short *)(lVar2 + -0x16) == 0x6a | 0xac;
LAB_140057ae9:
    pcVar19 = *(char **)(lVar2 + 8);
LAB_140057aed:
    puVar15 = FUN_14005c270((longlong *)param_4,bVar4,pcVar19,(char *)0x0);
    *(undefined8 **)(lVar2 + -0x10) = puVar15;
    break;
  case 0xd6:
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + -0x28));
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + 8));
    puVar15 = FUN_14005c270((longlong *)param_4,0x30,*(char **)(lVar2 + -0x58),(char *)0x0);
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    if (puVar15 == (undefined8 *)0x0) {
      if (piVar16 != (int *)0x0) {
        FUN_140055d40((longlong)*param_4,piVar16);
      }
    }
    else {
      puVar15[4] = piVar16;
    }
    if (*(int *)(lVar2 + -0x40) == 0) break;
    pcVar19 = *(char **)(lVar2 + -0x58);
    goto LAB_140059081;
  case 0xd9:
    piVar16 = *(int **)(lVar2 + -0x10);
    if (piVar16 != (int *)0x0) {
      if (*piVar16 == 1) {
        pcVar19 = *(char **)(piVar16 + 2);
        uVar5 = FUN_1400691a0((longlong)pcVar19);
        if (((int)CONCAT62(extraout_var_02,uVar5) == 0) || (**(char **)(lVar2 + -0x58) == -0x50))
        goto LAB_140057f44;
        *(undefined8 *)(*(longlong *)(lVar2 + -0x10) + 8) = 0;
        if (*(int **)(lVar2 + -0x10) != (int *)0x0) {
          FUN_140055d40((longlong)*param_4,*(int **)(lVar2 + -0x10));
        }
        pcVar19 = (char *)FUN_14005c270((longlong *)param_4,0xad,pcVar19,(char *)0x0);
        puVar15 = FUN_14005c270((longlong *)param_4,0x35,*(char **)(lVar2 + -0x58),pcVar19);
        *(undefined8 **)(lVar2 + -0x58) = puVar15;
      }
      else {
LAB_140057f44:
        puVar15 = FUN_14005c270((longlong *)param_4,0x31,*(char **)(lVar2 + -0x58),(char *)0x0);
        *(undefined8 **)(lVar2 + -0x58) = puVar15;
        if (puVar15 == (undefined8 *)0x0) {
          if (*(int **)(lVar2 + -0x10) != (int *)0x0) {
            FUN_140055d40((longlong)*param_4,*(int **)(lVar2 + -0x10));
          }
        }
        else if (*(char *)puVar15[2] == -0x50) {
          puVar15 = FUN_1400691f0((longlong *)param_4,**(int **)((char *)puVar15[2] + 0x20),
                                  *(int **)(lVar2 + -0x10));
          if (puVar15 != (undefined8 *)0x0) {
            FUN_140061cc0((longlong *)param_4,(longlong)puVar15);
            FUN_140069320((longlong *)param_4,*(longlong *)(lVar2 + -0x58),puVar15);
          }
        }
        else {
          puVar15[4] = *(undefined8 *)(lVar2 + -0x10);
          FUN_1400693a0((longlong *)param_4,*(longlong *)(lVar2 + -0x58));
        }
      }
      iVar6 = *(int *)(lVar2 + -0x40);
      goto joined_r0x000140057a84;
    }
    FUN_140069120((longlong *)param_4,*(char **)(lVar2 + -0x58));
    pbVar31 = &DAT_1400ff6a3;
    if (*(int *)(lVar2 + -0x40) == 0) {
      pbVar31 = &DAT_14010407a;
    }
    piVar16 = (int *)FUN_140062460((longlong)*param_4,0x9a,pbVar31);
    goto LAB_14005908e;
  case 0xda:
    puVar15 = FUN_14005c270((longlong *)param_4,0x89,(char *)0x0,(char *)0x0);
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    goto LAB_14005829e;
  case 0xdb:
    puVar15 = FUN_14005c270((longlong *)param_4,0x31,*(char **)(lVar2 + -0x58),(char *)0x0);
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    FUN_140069320((longlong *)param_4,(longlong)puVar15,*(undefined8 **)(lVar2 + -0x10));
    iVar6 = *(int *)(lVar2 + -0x40);
joined_r0x000140057a84:
    if (iVar6 == 0) break;
    pcVar19 = *(char **)(lVar2 + -0x58);
    goto LAB_140059081;
  case 0xdc:
    piVar17 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x28),
                            (undefined8 *)(lVar2 + -0x10));
    puVar15 = FUN_140061fe0((longlong *)param_4,(undefined8 *)0x0,(undefined8 *)piVar17,0,0,0,0,0,0)
    ;
    piVar16 = *(int **)(lVar2 + 8);
    if (piVar16 != (int *)0x0) {
      if ((piVar17 == (int *)0x0) || (puVar15 == (undefined8 *)0x0)) {
        FUN_140055d40((longlong)*param_4,piVar16);
      }
      else {
        iVar6 = *piVar17;
        *(int **)(piVar17 + (longlong)iVar6 * 0x1c + -2) = piVar16;
        *(byte *)(piVar17 + (longlong)iVar6 * 0x1c + -10) =
             *(byte *)(piVar17 + (longlong)iVar6 * 0x1c + -10) | 4;
      }
    }
    puVar14 = FUN_14005c270((longlong *)param_4,0x31,*(char **)(lVar2 + -0x58),(char *)0x0);
    *(undefined8 **)(lVar2 + -0x58) = puVar14;
    FUN_140069320((longlong *)param_4,(longlong)puVar14,puVar15);
    if (*(int *)(lVar2 + -0x40) == 0) break;
    pcVar19 = *(char **)(lVar2 + -0x58);
LAB_140059081:
    piVar16 = (int *)FUN_14005c270((longlong *)param_4,0x13,pcVar19,(char *)0x0);
    goto LAB_14005908e;
  case 0xdd:
    puVar15 = FUN_14005c270((longlong *)param_4,0x14,(char *)0x0,(char *)0x0);
    *(undefined8 **)(lVar2 + -0x40) = puVar15;
LAB_14005829e:
    FUN_140069320((longlong *)param_4,(longlong)puVar15,*(undefined8 **)(lVar2 + -0x10));
    break;
  case 0xde:
    puVar15 = FUN_14005c270((longlong *)param_4,0x9c,*(char **)(lVar2 + -0x40),(char *)0x0);
    *(undefined8 **)(lVar2 + -0x58) = puVar15;
    if (puVar15 == (undefined8 *)0x0) {
      if (*(int **)(lVar2 + -0x28) != (int *)0x0) {
        FUN_140055d40((longlong)*param_4,*(int **)(lVar2 + -0x28));
      }
      if (*(char **)(lVar2 + -0x10) != (char *)0x0) {
        FUN_14004fd70((longlong)*param_4,*(char **)(lVar2 + -0x10));
      }
    }
    else {
      piVar16 = *(int **)(lVar2 + -0x28);
      if (*(char **)(lVar2 + -0x10) != (char *)0x0) {
        piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + -0x10));
        puVar15 = *(undefined8 **)(lVar2 + -0x58);
      }
      puVar15[4] = piVar16;
      FUN_1400693a0((longlong *)param_4,*(longlong *)(lVar2 + -0x58));
    }
    break;
  case 0xdf:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x58),*(char **)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x58) = piVar16;
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + 8));
    goto LAB_14005908e;
  case 0xe0:
    piVar16 = (int *)FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + -0x28));
    *(int **)(lVar2 + -0x40) = piVar16;
    piVar16 = FUN_1400621d0((longlong *)param_4,piVar16,*(char **)(lVar2 + 8));
    *(int **)(lVar2 + -0x40) = piVar16;
    break;
  case 0xe6:
    piVar16 = FUN_1400621d0((longlong *)param_4,*(int **)(lVar2 + -0x28),*(char **)(lVar2 + 8));
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0xe7:
    puVar15 = FUN_1400b0080((longlong)*param_4,*(char **)(lVar2 + 8));
    *(undefined8 **)(lVar2 + 8) = puVar15;
    break;
  case 0xea:
    piVar16 = FUN_140062800((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x58),
                            (undefined8 *)0x0);
    FUN_14005c9f0((ulonglong *)param_4,(undefined8 *)(lVar2 + -0xa0),(undefined8 *)(lVar2 + -0x88),
                  piVar16,*(uint **)(lVar2 + -0x28),*(int *)(lVar2 + -0xe8),lVar2 + -0x100,
                  *(char **)(lVar2 + 8),0,*(int *)(lVar2 + -0xb8),0);
    if ((1 < *(byte *)((longlong)param_4 + 0x10c)) &&
       ((undefined8 *)param_4[0x28] != (undefined8 *)0x0)) {
      FUN_140062b10((longlong *)param_4,*(undefined8 *)param_4[0x28],(undefined8 *)(lVar2 + -0x58));
    }
    break;
  case 0xeb:
  case 0x115:
    *(undefined4 *)(lVar2 + 8) = 2;
    break;
  case 0xec:
    *(undefined4 *)(lVar2 + 0x20) = 0;
    break;
  case 0xef:
    piVar16 = FUN_1400693f0((longlong *)param_4,*(int **)(lVar2 + -0x58),
                            (undefined8 *)(lVar2 + -0x28),*(int *)(lVar2 + -0x10),
                            *(int *)(lVar2 + 8));
    goto LAB_14005908e;
  case 0xf0:
    piVar16 = FUN_1400693f0((longlong *)param_4,(int *)0x0,(undefined8 *)(lVar2 + -0x28),
                            *(int *)(lVar2 + -0x10),*(int *)(lVar2 + 8));
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0xf3:
    FUN_1400694b0((longlong *)param_4,*(int **)(lVar2 + 8),*(int *)(lVar2 + -0x10));
    break;
  case 0xf4:
    FUN_140069920((ulonglong *)param_4,(undefined8 *)0x0,*(byte **)(lVar2 + 8));
    break;
  case 0xf5:
    FUN_140069920((ulonglong *)param_4,(undefined8 *)(lVar2 + -0x10),*(byte **)(lVar2 + 8));
    break;
  case 0xf8:
    FUN_140069c50((ulonglong *)param_4,(longlong *)(lVar2 + -0x10),(longlong *)(lVar2 + 8),
                  (undefined8 *)0x0,0);
    break;
  case 0xf9:
    plVar35 = (longlong *)(lVar2 + -0x40);
    plVar30 = (longlong *)(lVar2 + -0x28);
    puVar15 = (undefined8 *)(lVar2 + 8);
    goto LAB_14005819a;
  case 0xfa:
    plVar35 = (longlong *)(lVar2 + -0x58);
    plVar30 = (longlong *)(lVar2 + -0x40);
    puVar15 = (undefined8 *)(lVar2 + -0x10);
LAB_14005819a:
    iVar6 = 0;
LAB_1400581b8:
    FUN_140069c50((ulonglong *)param_4,plVar35,plVar30,puVar15,iVar6);
    break;
  case 0xfb:
    plVar35 = (longlong *)(lVar2 + -0x40);
    plVar30 = (longlong *)(lVar2 + -0x28);
    puVar15 = (undefined8 *)(lVar2 + 8);
    goto LAB_1400581b0;
  case 0xfc:
    plVar35 = (longlong *)(lVar2 + -0x58);
    plVar30 = (longlong *)(lVar2 + -0x40);
    puVar15 = (undefined8 *)(lVar2 + -0x10);
LAB_1400581b0:
    iVar6 = 1;
    goto LAB_1400581b8;
  case 0xff:
    local_88 = *(undefined8 *)(lVar2 + -0x40);
    uStack_80 = CONCAT44(uStack_80._4_4_,
                         (*(int *)(lVar2 + 8) - (int)local_88) + *(int *)(lVar2 + 0x10));
    FUN_14006e7e0((longlong *)param_4,*(undefined8 **)(lVar2 + -0x10),&local_88);
    break;
  case 0x100:
    FUN_14006ed60((longlong *)param_4,(undefined8 *)(lVar2 + -0xa0),(undefined8 *)(lVar2 + -0x88),
                  *(int *)(lVar2 + -0x70),(char)*(undefined4 *)(lVar2 + -0x58),
                  *(ulonglong **)(lVar2 + -0x50),*(int **)(lVar2 + -0x28),*(char **)(lVar2 + 8),
                  *(int *)(lVar2 + -0xe8),*(int *)(lVar2 + -0xb8));
    if (*(int *)(lVar2 + -0x80) == 0) {
      *(undefined8 *)(lVar2 + -0xe8) = *(undefined8 *)(lVar2 + -0xa0);
      *(undefined8 *)(lVar2 + -0xe0) = *(undefined8 *)(lVar2 + -0x98);
    }
    else {
      *(undefined8 *)(lVar2 + -0xe8) = *(undefined8 *)(lVar2 + -0x88);
      *(undefined8 *)(lVar2 + -0xe0) = *(undefined8 *)(lVar2 + -0x80);
    }
    break;
  case 0x101:
    *(uint *)(lVar2 + 8) = (uint)*(ushort *)(lVar2 + 2);
    break;
  case 0x102:
    *(undefined4 *)(lVar2 + -0x10) = 0x41;
    break;
  case 0x103:
    *(undefined4 *)(lVar2 + 0x20) = 0x21;
    break;
  case 0x104:
  case 0x105:
    *(uint *)(lVar2 + 8) = (uint)*(ushort *)(lVar2 + 2);
    *(undefined8 *)(lVar2 + 0x10) = 0;
    break;
  case 0x106:
    *(undefined4 *)(lVar2 + -0x28) = 0x80;
    *(undefined8 *)(lVar2 + -0x20) = *(undefined8 *)(lVar2 + 8);
    break;
  case 0x109:
    uVar9 = *(undefined8 *)(lVar2 + -0x10);
    *(undefined8 *)(*(longlong *)(*(longlong *)(lVar2 + -0x28) + 0x58) + 0x50) = uVar9;
    *(undefined8 *)(*(longlong *)(lVar2 + -0x28) + 0x58) = uVar9;
    break;
  case 0x10a:
    *(longlong *)(*(longlong *)(lVar2 + -0x10) + 0x58) = *(longlong *)(lVar2 + -0x10);
    break;
  case 0x10b:
    *(undefined8 *)(lVar2 + -0x28) = *(undefined8 *)(lVar2 + 8);
    *(undefined8 *)(lVar2 + -0x20) = *(undefined8 *)(lVar2 + 0x10);
    goto LAB_140057931;
  case 0x10c:
    goto LAB_140057931;
  case 0x10d:
LAB_140057931:
    FUN_1400117e0((longlong *)param_4);
    break;
  case 0x10e:
    pauVar12 = FUN_14006f790((longlong *)param_4,(undefined8 *)(lVar2 + -0x88),
                             *(int **)(lVar2 + -0x28),*(int **)(lVar2 + -0x40),
                             *(char **)(lVar2 + -0x10),*(undefined1 *)(lVar2 + -0xa0),
                             *(longlong *)(lVar2 + -0xb8),(int)*(undefined8 *)(lVar2 + 8));
    *(undefined1 (**) [16])(lVar2 + -0xb8) = pauVar12;
    break;
  case 0x10f:
    pauVar12 = FUN_14006f890((longlong *)param_4,(undefined8 *)(lVar2 + -0x58),
                             *(ulonglong **)(lVar2 + -0x40),*(undefined8 **)(lVar2 + -0x28),
                             *(undefined1 *)(lVar2 + -0x88),*(undefined8 **)(lVar2 + -0x10),
                             *(longlong *)(lVar2 + -0xa0),(int)*(undefined8 *)(lVar2 + 8));
    *(undefined1 (**) [16])(lVar2 + -0xa0) = pauVar12;
    break;
  case 0x110:
    pauVar12 = FUN_14006f9c0((longlong *)param_4,(undefined8 *)(lVar2 + -0x40),
                             *(char **)(lVar2 + -0x10),*(longlong *)(lVar2 + -0x70),
                             (int)*(undefined8 *)(lVar2 + 8));
    *(undefined1 (**) [16])(lVar2 + -0x70) = pauVar12;
    break;
  case 0x111:
    puVar15 = FUN_14006fa50((longlong)*param_4,*(undefined8 **)(lVar2 + -0x10),
                            *(longlong *)(lVar2 + -0x28),(int)*(undefined8 *)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    break;
  case 0x112:
    puVar15 = FUN_14005c270((longlong *)param_4,0x47,(char *)0x0,(char *)0x0);
    *(undefined8 **)(lVar2 + -0x40) = puVar15;
    if (puVar15 != (undefined8 *)0x0) {
      *(undefined1 *)((longlong)puVar15 + 1) = 4;
    }
    break;
  case 0x113:
    lVar20 = FUN_140062560((longlong)*param_4,0x47,(undefined8 *)(lVar2 + -0x10),1);
    *(longlong *)(lVar2 + -0x70) = lVar20;
    if (lVar20 != 0) {
      *(undefined1 *)(lVar20 + 1) = *(undefined1 *)(lVar2 + -0x40);
    }
    break;
  case 0x116:
    *(undefined4 *)(lVar2 + 8) = 3;
    break;
  case 0x117:
    FUN_14006fb90((longlong *)param_4,*(int **)(lVar2 + 8),*(int *)(lVar2 + -0x10));
    break;
  case 0x118:
    pcVar19 = *(char **)(lVar2 + -0x40);
    pcVar10 = *(char **)(lVar2 + -0x10);
    pcVar11 = *(char **)(lVar2 + 8);
    pcVar29 = "\x03";
    iVar6 = 0x18;
    pcVar34 = pcVar19;
    goto LAB_140057545;
  case 0x119:
    pcVar19 = *(char **)(lVar2 + 8);
    pcVar10 = (char *)0x0;
    pcVar29 = "\x01";
    iVar6 = 0x19;
    pcVar34 = (char *)0x0;
    pcVar11 = pcVar19;
LAB_140057545:
    FUN_1400c15b0((longlong *)param_4,iVar6,pcVar29,(longlong)pcVar19,pcVar34,pcVar10,pcVar11);
    break;
  case 0x11c:
    FUN_14006ff50((ulonglong *)param_4,(longlong *)0x0,(longlong *)0x0);
    break;
  case 0x11d:
    FUN_14006ff50((ulonglong *)param_4,(longlong *)(lVar2 + -0x10),(longlong *)(lVar2 + 8));
    break;
  case 0x11e:
    FUN_140070930((ulonglong *)param_4,(undefined8 *)0x0,(undefined8 *)0x0);
    break;
  case 0x11f:
    FUN_140070930((ulonglong *)param_4,(undefined8 *)(lVar2 + -0x10),(undefined8 *)(lVar2 + 8));
    break;
  case 0x120:
    FUN_140070e50((ulonglong *)param_4,*(int **)(lVar2 + -0x40),(undefined8 *)(lVar2 + 8));
    break;
  case 0x121:
    *(int *)(lVar2 + -8) =
         (*(int *)(param_4 + 0x1f) - *(int *)(lVar2 + -0x10)) + *(int *)(param_4 + 0x20);
    FUN_1400713a0((longlong *)param_4,(undefined8 *)(lVar2 + -0x10),param_3,(longlong *)param_4);
    break;
  case 0x122:
    FUN_140071860((ulonglong *)param_4,*(int **)(lVar2 + -0x40),(undefined8 *)(lVar2 + 8));
    break;
  case 0x123:
    puVar25 = *param_4;
    *(char *)((longlong)param_4 + 0x24) = *(char *)((longlong)param_4 + 0x24) + '\x01';
    piVar16 = (int *)(puVar25 + 0x1a0);
    *piVar16 = *piVar16 + 1;
    *(undefined2 *)(puVar25 + 0x1a4) = 0;
    FUN_140071fc0((longlong *)param_4,*(int **)(lVar2 + 8));
    break;
  case 0x124:
    FUN_1400722e0((longlong *)param_4,*(int **)(lVar2 + -0x70),(undefined8 *)(lVar2 + -0x28),
                  (undefined8 *)(lVar2 + 8));
    break;
  case 0x125:
    FUN_140072880((longlong *)param_4,(int *)0x0);
    break;
  case 0x126:
    FUN_140072880((longlong *)param_4,(int *)(lVar2 + 8));
    break;
  case 0x127:
    FUN_140072f70((longlong *)param_4,(longlong *)(lVar2 + -0x40),(longlong *)(lVar2 + -0x28),
                  (int *)(lVar2 + 8),*(int *)(lVar2 + -0x58));
    break;
  case 0x128:
    FUN_1400731e0((longlong *)param_4);
    break;
  case 0x129:
  case 0x12a:
  case 299:
    if (param_4[0x2b] == (undefined *)0x0) {
      param_4[0x2b] = *(undefined **)(lVar2 + 8);
      *(undefined4 *)(param_4 + 0x2c) = *(undefined4 *)(lVar2 + 0x10);
    }
    else {
      *(int *)(param_4 + 0x2c) =
           ((int)*(undefined **)(lVar2 + 8) + *(int *)(lVar2 + 0x10)) - (int)param_4[0x2b];
    }
    break;
  case 300:
  case 0x12d:
    FUN_140073270((longlong *)param_4,*(int **)(lVar2 + 8),'\x01');
    break;
  case 0x12e:
    *(undefined1 *)(lVar2 + 8) = 1;
    break;
  case 0x12f:
    *(undefined1 *)(lVar2 + -0x10) = 0;
    break;
  case 0x130:
    *(undefined1 *)(lVar2 + -0x28) = 2;
    break;
  case 0x131:
    puVar15 = FUN_140073310((longlong *)param_4,(undefined8 *)(lVar2 + -0x70),
                            *(int **)(lVar2 + -0x58),*(undefined8 **)(lVar2 + -0x10),
                            *(undefined1 *)(lVar2 + -0x40));
    *(undefined8 **)(lVar2 + -0x70) = puVar15;
    break;
  case 0x132:
    piVar16 = FUN_140073470((longlong *)param_4,(int *)0x0,*(ulonglong **)(lVar2 + 8));
    *(int **)(lVar2 + 8) = piVar16;
    break;
  case 0x133:
    piVar16 = FUN_140073470((longlong *)param_4,*(int **)(lVar2 + -0x28),*(ulonglong **)(lVar2 + 8))
    ;
    *(int **)(lVar2 + -0x28) = piVar16;
    break;
  case 0x135:
    FUN_140073770((longlong *)param_4,*(longlong *)(lVar2 + 8),*(longlong **)(lVar2 + -0x28));
    *(undefined8 *)(*(longlong *)(lVar2 + 8) + 0x40) = *(undefined8 *)(lVar2 + -0x28);
    goto switchD_140056752_caseD_85;
  case 0x136:
    if (*(longlong *)(lVar2 + -0x10) == 0) {
      piVar16 = (int *)0x0;
    }
    else {
      puVar15 = *(undefined8 **)(lVar2 + -0x58);
      if (puVar15 == (undefined8 *)0x0) {
LAB_140058dde:
        puVar14 = (undefined8 *)0x0;
      }
      else {
        uVar18 = (ulonglong)*(uint *)(lVar2 + -0x50);
        puVar14 = FUN_14001cfd0((longlong)*param_4,uVar18 + 1);
        if (puVar14 == (undefined8 *)0x0) goto LAB_140058dde;
        FUN_1400d2d90(puVar14,puVar15,uVar18);
        *(undefined1 *)((longlong)puVar14 + uVar18) = 0;
      }
      **(undefined8 **)(lVar2 + -0x10) = puVar14;
      piVar16 = *(int **)(lVar2 + -0x10);
    }
    goto LAB_14005908e;
  case 0x137:
    lVar20 = *(longlong *)(lVar2 + 8);
    piVar17 = *(int **)(lVar2 + -0x28);
    piVar16 = *(int **)(lVar2 + -0x10);
    puVar15 = (undefined8 *)0x0;
    goto LAB_140057d18;
  case 0x138:
    lVar20 = *(longlong *)(lVar2 + 8);
    FUN_140073920((longlong *)param_4,lVar20,*(int **)(lVar2 + -0x28),*(int **)(lVar2 + -0x10),
                  (undefined8 *)(lVar2 + -0x70));
    *(longlong *)(lVar2 + -0x70) = lVar20;
    break;
  case 0x139:
    piVar16 = *(int **)(lVar2 + -0x10);
    lVar20 = *(longlong *)(lVar2 + 8);
    if (lVar20 == 0) {
      if (piVar16 != (int *)0x0) {
        FUN_140055d40((longlong)*param_4,piVar16);
      }
      *(undefined8 *)(lVar2 + -0x40) = 0;
    }
    else {
      *(undefined8 *)(lVar20 + 0x10) = 0;
      *(int **)(lVar20 + 0x18) = piVar16;
      *(longlong *)(lVar2 + -0x40) = lVar20;
    }
    break;
  case 0x13a:
    piVar16 = *(int **)(lVar2 + -0x10);
    lVar20 = *(longlong *)(lVar2 + 8);
    puVar15 = (undefined8 *)(lVar2 + -0x58);
    piVar17 = (int *)0x0;
LAB_140057d18:
    FUN_140073920((longlong *)param_4,lVar20,piVar17,piVar16,puVar15);
    *(longlong *)(lVar2 + -0x58) = lVar20;
    break;
  case 0x13c:
    lVar20 = *(longlong *)(lVar2 + 8);
    FUN_140073920((longlong *)param_4,lVar20,(int *)0x0,(int *)0x0,(undefined8 *)(lVar2 + -0x10));
    *(longlong *)(lVar2 + -0x10) = lVar20;
    break;
  case 0x13d:
    puVar15 = FUN_1400739d0((longlong *)param_4,0,0x5a,(char *)0x0,0x55,(char *)0x0,0);
    *(undefined8 **)(lVar2 + 0x20) = puVar15;
    break;
  case 0x13e:
    puVar15 = FUN_1400739d0((longlong *)param_4,*(int *)(lVar2 + -0x28),*(int *)(lVar2 + -0x10),
                            *(char **)(lVar2 + -8),0x55,(char *)0x0,*(byte *)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0x28) = puVar15;
    break;
  case 0x13f:
    puVar15 = FUN_1400739d0((longlong *)param_4,*(int *)(lVar2 + -0x70),*(int *)(lVar2 + -0x40),
                            *(char **)(lVar2 + -0x38),*(int *)(lVar2 + -0x10),*(char **)(lVar2 + -8)
                            ,*(byte *)(lVar2 + 8));
    *(undefined8 **)(lVar2 + -0x70) = puVar15;
    break;
  case 0x142:
  case 0x144:
  case 0x146:
    *(ulonglong *)(lVar2 + -0x10) = (ulonglong)*(ushort *)(lVar2 + -0x16);
    *(undefined8 *)(lVar2 + -8) = 0;
    break;
  case 0x145:
    uVar9 = *(undefined8 *)(lVar2 + -0x10);
    *(ulonglong *)(lVar2 + -0x10) = (ulonglong)*(ushort *)(lVar2 + 2);
    *(undefined8 *)(lVar2 + -8) = uVar9;
    break;
  case 0x147:
    *(undefined1 *)(lVar2 + 0x20) = 0;
    break;
  case 0x148:
    *(undefined1 *)(lVar2 + -0x10) = *(undefined1 *)(lVar2 + 8);
    break;
  case 0x149:
  case 0x14a:
    *(undefined1 *)(lVar2 + -0x10) = *(undefined1 *)(lVar2 + -0x16);
    break;
  case 0x14b:
    *(undefined1 *)(lVar2 + 8) = *(undefined1 *)(lVar2 + 2);
    break;
  case 0x14d:
    pcVar19 = *(char **)(lVar2 + -0x10);
    if (*(longlong *)(lVar2 + 8) == 0) {
      if (pcVar19 != (char *)0x0) {
        FUN_14004fd70((longlong)*param_4,pcVar19);
      }
    }
    else {
      *(char **)(*(longlong *)(lVar2 + 8) + 0x48) = pcVar19;
    }
    goto switchD_140056752_caseD_7d;
  case 0x14f:
    lVar20 = FUN_14000e500(*param_4,0x90);
    if (lVar20 == 0) {
      if (*(char **)(lVar2 + 8) != (char *)0x0) {
        FUN_14004fd70((longlong)*param_4,*(char **)(lVar2 + 8));
      }
      *(undefined8 *)(lVar2 + 8) = 0;
    }
    else {
      *(undefined1 *)(lVar20 + 0x20) = 0xa5;
      *(undefined8 *)(lVar20 + 0x48) = *(undefined8 *)(lVar2 + 8);
      *(longlong *)(lVar2 + 8) = lVar20;
    }
    break;
  case 0x151:
    lVar20 = FUN_14000e500(*param_4,0x90);
    *(longlong *)(lVar2 + -0x10) = lVar20;
    if (lVar20 == 0) break;
    puVar15 = *(undefined8 **)(lVar2 + 8);
    if (puVar15 == (undefined8 *)0x0) {
LAB_140058df0:
      puVar14 = (undefined8 *)0x0;
    }
    else {
      uVar18 = (ulonglong)*(uint *)(lVar2 + 0x10);
      puVar14 = FUN_14001cfd0((longlong)*param_4,uVar18 + 1);
      if (puVar14 == (undefined8 *)0x0) goto LAB_140058df0;
      FUN_1400d2d90(puVar14,puVar15,uVar18);
      *(undefined1 *)((longlong)puVar14 + uVar18) = 0;
    }
    **(undefined8 **)(lVar2 + -0x10) = puVar14;
    break;
  case 0x152:
    piVar16 = *(int **)(lVar2 + -0x10);
LAB_14005908e:
    *(int **)(lVar2 + -0x58) = piVar16;
  }
switchD_140056752_caseD_e3:
  uVar1 = *(ushort *)(&DAT_140104190 + uVar33 * 2);
  lVar20 = (longlong)(char)(&DAT_140101440)[uVar33];
  uVar5 = *(undefined2 *)
           (&DAT_140102bc0 +
           (ulonglong)uVar1 * 2 +
           (longlong)*(short *)(&DAT_140107b30 + (ulonglong)*(ushort *)(lVar2 + lVar20 * 0x18) * 2)
           * 2);
  *param_1 = lVar2 + 0x18 + lVar20 * 0x18;
  *(undefined2 *)(lVar2 + 0x18 + lVar20 * 0x18) = uVar5;
  *(ushort *)(lVar2 + 0x1a + lVar20 * 0x18) = uVar1;
  return;
switchD_140056752_caseD_85:
  *(undefined8 *)(lVar2 + -0x28) = *(undefined8 *)(lVar2 + 8);
  goto switchD_140056752_caseD_e3;
switchD_140056752_caseD_7d:
  *(undefined8 *)(lVar2 + -0x10) = *(undefined8 *)(lVar2 + 8);
  goto switchD_140056752_caseD_e3;
}

