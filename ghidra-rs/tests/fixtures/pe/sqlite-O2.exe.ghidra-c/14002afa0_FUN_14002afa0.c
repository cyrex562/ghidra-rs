
uint FUN_14002afa0(longlong *param_1)

{
  longlong lVar1;
  longlong lVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  uint uVar9;
  longlong lVar10;
  longlong *plVar11;
  bool bVar12;
  undefined1 auVar13 [16];
  int local_4c;
  undefined8 local_48;
  undefined8 uStack_40;
  uint local_2c;
  
  lVar10 = param_1[0x24];
  if (lVar10 == 0) {
    uVar4 = 0;
    if (*(char *)((longlong)param_1 + 0x15) == '\0') {
      do {
        bVar3 = *(byte *)((longlong)param_1 + 0x16);
        if ((bVar3 != 5) && (bVar3 != 0)) {
          if (1 < bVar3) goto LAB_14002b3ce;
LAB_14002b1e1:
          lVar10 = *param_1;
          local_2c = 1;
          lVar1 = *(longlong *)param_1[10];
          if ((lVar1 == 0) &&
             ((uVar4 = (**(code **)(lVar10 + 0x38))(lVar10,param_1[0x1b],0,&local_2c), uVar4 != 0 ||
              (local_2c == 0)))) {
            if (uVar4 != 0) goto LAB_14002b0d2;
          }
          else {
            local_4c = 0;
            uVar4 = (**(code **)(*(longlong *)param_1[9] + 0x48))((longlong *)param_1[9],&local_4c);
            bVar12 = true;
            if (local_4c == 0 && uVar4 == 0) {
              lVar2 = param_1[0x24];
              if (((lVar2 == 0) || (*(short *)(lVar2 + 0x3c) < 0)) ||
                 (uVar4 = *(uint *)(lVar2 + 0x5c), uVar4 == 0)) {
                lVar2 = *(longlong *)param_1[9];
                if (lVar2 != 0) {
                  local_48 = 0;
                  uVar4 = (**(code **)(lVar2 + 0x30))((longlong *)param_1[9],&local_48);
                  if (uVar4 == 0) {
                    uVar6 = param_1[0x18];
                    uVar7 = (local_48 + uVar6) - 1;
                    if ((uVar7 | uVar6) >> 0x20 == 0) {
                      uVar4 = (uint)((uVar7 & 0xffffffff) / (uVar6 & 0xffffffff));
                    }
                    else {
                      uVar4 = (uint)((longlong)uVar7 / (longlong)uVar6);
                    }
                    goto LAB_14002b2e5;
                  }
                  goto LAB_14002b0d2;
                }
                uVar4 = 0;
LAB_14002b2f5:
                if ((lVar1 == 0) && (uVar4 == 0)) {
                  if (DAT_14011ea70 != (code *)0x0) {
                    (*DAT_14011ea70)();
                  }
                  bVar3 = *(byte *)((longlong)param_1 + 0x16);
                  if ((bVar3 < 6) && ((0x23U >> (bVar3 & 0x1f) & 1) != 0)) {
                    if (*(char *)((longlong)param_1 + 0x11) != '\0') {
joined_r0x00014002b32b:
                      if (bVar3 != 5) {
                        *(undefined1 *)((longlong)param_1 + 0x16) = 2;
                      }
                      goto LAB_14002b331;
                    }
                    iVar5 = (**(code **)(*(longlong *)param_1[9] + 0x38))((longlong *)param_1[9],2);
                    if (iVar5 == 0) {
                      bVar3 = *(byte *)((longlong)param_1 + 0x16);
                      goto joined_r0x00014002b32b;
                    }
                  }
                  else {
LAB_14002b331:
                    if (*(code **)(lVar10 + 0x30) != (code *)0x0) {
                      (**(code **)(lVar10 + 0x30))(lVar10,param_1[0x1b]);
                    }
                    if ((char)param_1[1] == '\0') {
                      FUN_140028dd0((longlong)param_1,1);
                    }
                  }
                  if (DAT_14011ea78 != (code *)0x0) {
                    (*DAT_14011ea78)();
                  }
                  goto LAB_14002b57e;
                }
              }
              else {
LAB_14002b2e5:
                if (uVar4 <= *(uint *)((longlong)param_1 + 0xbc)) goto LAB_14002b2f5;
                *(uint *)((longlong)param_1 + 0xbc) = uVar4;
              }
              if (lVar1 == 0) {
                local_48 = CONCAT44(local_48._4_4_,0x801);
                uVar4 = (**(code **)(lVar10 + 0x28))
                                  (lVar10,param_1[0x1b],param_1[10],0x801,&local_48);
                if (uVar4 == 0xe) goto LAB_14002b3ce;
                if (uVar4 != 0) goto LAB_14002b3bd;
              }
              local_48 = local_48 & 0xffffffffffffff00;
              uVar4 = (**(code **)(*(longlong *)param_1[10] + 0x10))
                                ((longlong *)param_1[10],&local_48,1,0);
              if (uVar4 == 0x20a) {
                uVar4 = 0;
              }
              if (lVar1 == 0) {
                plVar11 = (longlong *)param_1[10];
                if (*plVar11 != 0) {
                  (**(code **)(*plVar11 + 8))(plVar11);
                  *plVar11 = 0;
                }
              }
              bVar12 = (char)local_48 == '\0';
            }
LAB_14002b3bd:
            if (uVar4 != 0) goto LAB_14002b0d2;
            if (!bVar12) goto LAB_14002b3ce;
          }
LAB_14002b57e:
          if (((char)param_1[2] == '\0') && (*(char *)((longlong)param_1 + 0x1c) != '\0')) {
            uVar4 = (**(code **)(*(longlong *)param_1[9] + 0x10))
                              ((longlong *)param_1[9],&local_48,0x10,0x18);
            if (uVar4 != 0) {
              if (uVar4 != 0x20a) goto LAB_14002b0ca;
              local_48 = 0;
              uStack_40 = 0;
            }
            auVar13[0] = -((char)param_1[0x11] == (char)local_48);
            auVar13[1] = -(*(char *)((longlong)param_1 + 0x89) == local_48._1_1_);
            auVar13[2] = -(*(char *)((longlong)param_1 + 0x8a) == local_48._2_1_);
            auVar13[3] = -(*(char *)((longlong)param_1 + 0x8b) == local_48._3_1_);
            auVar13[4] = -(*(char *)((longlong)param_1 + 0x8c) == local_48._4_1_);
            auVar13[5] = -(*(char *)((longlong)param_1 + 0x8d) == local_48._5_1_);
            auVar13[6] = -(*(char *)((longlong)param_1 + 0x8e) == local_48._6_1_);
            auVar13[7] = -(*(char *)((longlong)param_1 + 0x8f) == local_48._7_1_);
            auVar13[8] = -((char)param_1[0x12] == (char)uStack_40);
            auVar13[9] = -(*(char *)((longlong)param_1 + 0x91) == uStack_40._1_1_);
            auVar13[10] = -(*(char *)((longlong)param_1 + 0x92) == uStack_40._2_1_);
            auVar13[0xb] = -(*(char *)((longlong)param_1 + 0x93) == uStack_40._3_1_);
            auVar13[0xc] = -(*(char *)((longlong)param_1 + 0x94) == uStack_40._4_1_);
            auVar13[0xd] = -(*(char *)((longlong)param_1 + 0x95) == uStack_40._5_1_);
            auVar13[0xe] = -(*(char *)((longlong)param_1 + 0x96) == uStack_40._6_1_);
            auVar13[0xf] = -(*(char *)((longlong)param_1 + 0x97) == uStack_40._7_1_);
            if (((ushort)((ushort)(SUB161(auVar13 >> 7,0) & 1) |
                          (ushort)(SUB161(auVar13 >> 0xf,0) & 1) << 1 |
                          (ushort)(SUB161(auVar13 >> 0x17,0) & 1) << 2 |
                          (ushort)(SUB161(auVar13 >> 0x1f,0) & 1) << 3 |
                          (ushort)(SUB161(auVar13 >> 0x27,0) & 1) << 4 |
                          (ushort)(SUB161(auVar13 >> 0x2f,0) & 1) << 5 |
                          (ushort)(SUB161(auVar13 >> 0x37,0) & 1) << 6 |
                          (ushort)(SUB161(auVar13 >> 0x3f,0) & 1) << 7 |
                          (ushort)(SUB161(auVar13 >> 0x47,0) & 1) << 8 |
                          (ushort)(SUB161(auVar13 >> 0x4f,0) & 1) << 9 |
                          (ushort)(SUB161(auVar13 >> 0x57,0) & 1) << 10 |
                          (ushort)(SUB161(auVar13 >> 0x5f,0) & 1) << 0xb |
                          (ushort)(SUB161(auVar13 >> 0x67,0) & 1) << 0xc |
                          (ushort)(SUB161(auVar13 >> 0x6f,0) & 1) << 0xd |
                          (ushort)(SUB161(auVar13 >> 0x77,0) & 1) << 0xe |
                         (ushort)(auVar13[0xf] >> 7) << 0xf) != 0xffff) &&
               (FUN_140028b00((longlong)param_1), *(char *)((longlong)param_1 + 0x1b) != '\0')) {
              (**(code **)(*(longlong *)param_1[9] + 0x90))((longlong *)param_1[9],0);
            }
          }
          uVar4 = FUN_14002b890(param_1);
          lVar10 = param_1[0x24];
          if (lVar10 != 0) goto LAB_14002afc2;
          goto LAB_14002b0c4;
        }
        if (*(char *)((longlong)param_1 + 0x11) != '\0') {
LAB_14002b138:
          if (bVar3 != 5) {
            *(undefined1 *)((longlong)param_1 + 0x16) = 1;
            goto LAB_14002b1e1;
          }
LAB_14002b3ce:
          uVar4 = 0x308;
          if (*(char *)((longlong)param_1 + 0x12) == '\0') {
            uVar8 = FUN_140025e70((longlong)param_1,4);
            uVar4 = (uint)uVar8;
            if (uVar4 == 0) {
              if (*(longlong *)param_1[10] == 0) {
                lVar10 = *param_1;
                uVar4 = (**(code **)(lVar10 + 0x38))(lVar10,param_1[0x1b],0,&local_48);
                plVar11 = (longlong *)param_1[10];
                if ((uVar4 == 0) && ((int)local_48 != 0)) {
                  local_2c = 0;
                  uVar4 = (**(code **)(lVar10 + 0x28))(lVar10,param_1[0x1b],plVar11,0x802,&local_2c)
                  ;
                  if ((uVar4 == 0) && (uVar4 = 0, (local_2c & 1) != 0)) {
                    FUN_140005f90(0xe,(undefined1 (*) [16])"%s at line %d of [%.10s]",
                                  2.65300934266133e-314,0xe24a);
                    plVar11 = (longlong *)param_1[10];
                    if (*plVar11 != 0) {
                      (**(code **)(*plVar11 + 8))(plVar11);
                      *plVar11 = 0;
                    }
                    uVar4 = 0xe;
                  }
                  plVar11 = (longlong *)param_1[10];
                }
                if (*plVar11 != 0) goto LAB_14002b4ae;
                if ((char)param_1[1] == '\0') {
                  FUN_140028dd0((longlong)param_1,1);
                }
LAB_14002b550:
                if (uVar4 == 0) goto LAB_14002b57e;
              }
              else {
LAB_14002b4ae:
                uVar4 = FUN_140029c20((longlong)param_1);
                if (uVar4 == 0) {
                  uVar6 = FUN_140027670(param_1,(uint)((char)param_1[2] == '\0'));
                  uVar4 = (uint)uVar6;
                  *(undefined1 *)((longlong)param_1 + 0x15) = 0;
                  goto LAB_14002b550;
                }
              }
              if (((char)uVar4 == '\r') || ((uVar4 & 0xff) == 10)) {
                *(uint *)(param_1 + 6) = uVar4;
                *(undefined1 *)((longlong)param_1 + 0x15) = 6;
                param_1[0x21] = (longlong)FUN_140025ee0;
              }
            }
          }
          goto LAB_14002b0d2;
        }
        uVar4 = (**(code **)(*(longlong *)param_1[9] + 0x38))((longlong *)param_1[9],1);
        if (uVar4 != 5) {
          if (uVar4 == 0) {
            bVar3 = *(byte *)((longlong)param_1 + 0x16);
            goto LAB_14002b138;
          }
          goto LAB_14002b0ca;
        }
        iVar5 = (*(code *)param_1[0x1c])(param_1[0x1d]);
      } while (iVar5 != 0);
      uVar4 = 5;
      goto LAB_14002b0d2;
    }
  }
  else {
LAB_14002afc2:
    local_48 = local_48 & 0xffffffff00000000;
    if (*(char *)(lVar10 + 0x40) != '\0') {
      if (*(char *)(lVar10 + 0x3f) == '\0') {
        (**(code **)(**(longlong **)(lVar10 + 8) + 0x70))(*(longlong **)(lVar10 + 8),0,1,9);
      }
      *(undefined1 *)(lVar10 + 0x40) = 0;
      *(undefined4 *)(lVar10 + 0x7c) = 0;
      *(undefined1 *)(lVar10 + 0x43) = 0;
    }
    if (-1 < (short)*(ushort *)(lVar10 + 0x3c)) {
      if (*(char *)(lVar10 + 0x3f) == '\0') {
        (**(code **)(**(longlong **)(lVar10 + 8) + 0x70))
                  (*(longlong **)(lVar10 + 8),*(ushort *)(lVar10 + 0x3c) + 3,1,5);
      }
      *(undefined2 *)(lVar10 + 0x3c) = 0xffff;
    }
    plVar11 = (longlong *)param_1[0x24];
    uVar9 = 1;
    do {
      uVar6 = FUN_140024630(plVar11,(undefined4 *)&local_48,0,uVar9);
      uVar9 = uVar9 + 1;
      uVar4 = (uint)uVar6;
    } while (uVar4 == 0xffffffff);
    if ((int)local_48 != 0 || uVar4 != 0) {
      *(int *)((longlong)param_1 + 0x84) = *(int *)((longlong)param_1 + 0x84) + 1;
      for (lVar10 = param_1[0xe]; lVar10 != 0; lVar10 = *(longlong *)(lVar10 + 0x40)) {
        *(undefined4 *)(lVar10 + 0x18) = 1;
      }
      FUN_140028b40((undefined8 *)param_1[0x23],0);
      if (*(char *)((longlong)param_1 + 0x1b) != '\0') {
        (**(code **)(*(longlong *)param_1[9] + 0x90))((longlong *)param_1[9],0,0);
      }
    }
  }
LAB_14002b0c4:
  if ((((char)param_1[2] != '\0') || (*(char *)((longlong)param_1 + 0x15) != '\0')) || (uVar4 != 0))
  {
LAB_14002b0ca:
    if (uVar4 != 0) {
LAB_14002b0d2:
      FUN_140026d50((longlong)param_1);
      return uVar4;
    }
    goto LAB_14002b2bb;
  }
  lVar10 = param_1[0x24];
  if (((lVar10 == 0) || (*(short *)(lVar10 + 0x3c) < 0)) ||
     (uVar4 = *(uint *)(lVar10 + 0x5c), uVar4 == 0)) {
    lVar10 = *(longlong *)param_1[9];
    if (lVar10 != 0) {
      local_48 = 0;
      uVar4 = (**(code **)(lVar10 + 0x30))((longlong *)param_1[9],&local_48);
      if (uVar4 != 0) goto LAB_14002b0d2;
      uVar6 = param_1[0x18];
      uVar7 = (local_48 + uVar6) - 1;
      if ((uVar7 | uVar6) >> 0x20 == 0) {
        uVar4 = (uint)((uVar7 & 0xffffffff) / (uVar6 & 0xffffffff));
      }
      else {
        uVar4 = (uint)((longlong)uVar7 / (longlong)uVar6);
      }
      goto LAB_14002b2aa;
    }
    uVar4 = 0;
  }
  else {
LAB_14002b2aa:
    if (*(uint *)((longlong)param_1 + 0xbc) < uVar4) {
      *(uint *)((longlong)param_1 + 0xbc) = uVar4;
    }
  }
  *(uint *)(param_1 + 4) = uVar4;
LAB_14002b2bb:
  *(undefined1 *)((longlong)param_1 + 0x15) = 1;
  *(undefined1 *)((longlong)param_1 + 0x1c) = 1;
  return 0;
}

