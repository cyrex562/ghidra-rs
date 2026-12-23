
longlong FUN_14001a970(longlong param_1,byte *param_2,longlong param_3)

{
  byte bVar1;
  char cVar2;
  uint uVar3;
  longlong lVar4;
  uint *puVar5;
  byte *pbVar6;
  ulonglong uVar7;
  char *pcVar8;
  byte bVar9;
  ulonglong uVar10;
  uint *puVar11;
  uint *puVar12;
  char *pcVar13;
  uint *puVar14;
  longlong lVar15;
  longlong lVar16;
  
  if (param_3 != 0) {
    if (0 < (longlong)*(int *)(param_1 + 0x28)) {
      lVar15 = *(longlong *)(param_1 + 0x20);
      uVar10 = 0;
LAB_14001a9a2:
      lVar4 = 0;
      do {
        bVar9 = *(byte *)(param_3 + lVar4);
        bVar1 = *(byte *)(*(longlong *)(lVar15 + uVar10 * 0x20) + lVar4);
        if (bVar9 == bVar1) {
          if ((ulonglong)bVar9 == 0) goto LAB_14001aa3d;
        }
        else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[bVar1]) goto LAB_14001a9f0;
        lVar4 = lVar4 + 1;
      } while( true );
    }
LAB_14001a9f9:
    lVar15 = 0;
    do {
      bVar9 = *(byte *)(param_3 + lVar15);
      if (bVar9 == (&DAT_1400ff83a)[lVar15]) {
        if ((ulonglong)bVar9 == 0) goto code_r0x00014001aa37;
      }
      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)(&DAT_1400ff83a)[lVar15]]) {
        return 0;
      }
      lVar15 = lVar15 + 1;
    } while( true );
  }
  lVar15 = *(longlong *)(param_1 + 0x20);
  lVar4 = *(longlong *)(lVar15 + 0x38);
  puVar5 = (uint *)(lVar4 + 8);
  if (*(longlong *)(lVar4 + 0x18) == 0) {
    puVar12 = (uint *)(lVar4 + 0xc);
    puVar14 = puVar5;
  }
  else {
    bVar9 = *param_2;
    if (bVar9 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      pbVar6 = param_2;
      do {
        pbVar6 = pbVar6 + 1;
        uVar3 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar3) * -0x61c8864f;
        bVar9 = *pbVar6;
      } while (bVar9 != 0);
    }
    puVar12 = (uint *)(*(longlong *)(lVar4 + 0x18) + ((ulonglong)uVar3 % (ulonglong)*puVar5) * 0x10)
    ;
    puVar14 = puVar12;
  }
  uVar3 = *puVar12;
  puVar12 = (uint *)&DAT_14011eb38;
  if (uVar3 != 0) {
    puVar14 = puVar14 + 2;
LAB_14001ac89:
    puVar14 = *(uint **)puVar14;
    uVar3 = uVar3 - 1;
    lVar4 = 0;
    do {
      bVar9 = *(byte *)(*(longlong *)(puVar14 + 6) + lVar4);
      if (bVar9 == param_2[lVar4]) {
        if ((ulonglong)bVar9 == 0) {
          puVar12 = puVar14;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[param_2[lVar4]]) goto LAB_14001acd0;
      lVar4 = lVar4 + 1;
    } while( true );
  }
LAB_14001acd9:
  if (*(longlong *)(puVar12 + 4) != 0) {
    return *(longlong *)(puVar12 + 4);
  }
  lVar4 = *(longlong *)(lVar15 + 0x18);
  puVar14 = (uint *)(lVar4 + 8);
  if (*(longlong *)(lVar4 + 0x18) == 0) {
    puVar11 = (uint *)(lVar4 + 0xc);
    puVar12 = puVar14;
  }
  else {
    bVar9 = *param_2;
    if (bVar9 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      pbVar6 = param_2;
      do {
        pbVar6 = pbVar6 + 1;
        uVar3 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar3) * -0x61c8864f;
        bVar9 = *pbVar6;
      } while (bVar9 != 0);
    }
    puVar11 = (uint *)(*(longlong *)(lVar4 + 0x18) + ((ulonglong)uVar3 % (ulonglong)*puVar14) * 0x10
                      );
    puVar12 = puVar11;
  }
  uVar3 = *puVar11;
  puVar11 = (uint *)&DAT_14011eb38;
  if (uVar3 != 0) {
    puVar12 = puVar12 + 2;
LAB_14001ad81:
    puVar12 = *(uint **)puVar12;
    uVar3 = uVar3 - 1;
    lVar4 = 0;
    do {
      bVar9 = *(byte *)(*(longlong *)(puVar12 + 6) + lVar4);
      if (bVar9 == param_2[lVar4]) {
        if ((ulonglong)bVar9 == 0) {
          puVar11 = puVar12;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[param_2[lVar4]]) goto LAB_14001adb5;
      lVar4 = lVar4 + 1;
    } while( true );
  }
LAB_14001adbe:
  if (*(longlong *)(puVar11 + 4) != 0) {
    return *(longlong *)(puVar11 + 4);
  }
  if (2 < (longlong)*(int *)(param_1 + 0x28)) {
    lVar4 = 2;
LAB_14001adf0:
    lVar16 = *(longlong *)(lVar15 + 0x18 + lVar4 * 0x20);
    puVar12 = (uint *)(lVar16 + 8);
    if (*(longlong *)(lVar16 + 0x18) == 0) {
      puVar11 = (uint *)(lVar16 + 0xc);
    }
    else {
      bVar9 = *param_2;
      uVar3 = 0;
      if (bVar9 != 0) {
        pbVar6 = param_2;
        do {
          pbVar6 = pbVar6 + 1;
          uVar3 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar3) * -0x61c8864f;
          bVar9 = *pbVar6;
        } while (bVar9 != 0);
      }
      puVar11 = (uint *)(*(longlong *)(lVar16 + 0x18) +
                        ((ulonglong)uVar3 % (ulonglong)*puVar12) * 0x10);
      puVar12 = puVar11;
    }
    uVar3 = *puVar11;
    puVar11 = (uint *)&DAT_14011eb38;
    if (uVar3 != 0) {
      puVar11 = puVar12 + 2;
LAB_14001ae6a:
      puVar11 = *(uint **)puVar11;
      uVar3 = uVar3 - 1;
      lVar16 = 0;
      do {
        bVar9 = *(byte *)(*(longlong *)(puVar11 + 6) + lVar16);
        if (bVar9 == param_2[lVar16]) {
          if ((ulonglong)bVar9 == 0) break;
        }
        else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[param_2[lVar16]]) goto LAB_14001aeb0;
        lVar16 = lVar16 + 1;
      } while( true );
    }
    goto LAB_14001aec0;
  }
LAB_14001aeda:
  cVar2 = '\0';
  if (param_2 == (byte *)0x0) {
    return 0;
  }
  bVar9 = *param_2;
  if ((ulonglong)bVar9 == 0) {
    pcVar13 = "sqlite_";
  }
  else {
    if ((bVar9 & 0xdf) == 0x53) {
      bVar9 = param_2[1];
      if ((ulonglong)bVar9 == 0) {
        pcVar13 = "qlite_";
        goto LAB_14001b28e;
      }
      if ((bVar9 & 0xdf) == 0x51) {
        bVar9 = param_2[2];
        if ((ulonglong)bVar9 == 0) {
          pcVar13 = "lite_";
          goto LAB_14001b28e;
        }
        if ((bVar9 & 0xdf) == 0x4c) {
          bVar9 = param_2[3];
          if ((ulonglong)bVar9 == 0) {
            pcVar13 = "ite_";
            goto LAB_14001b28e;
          }
          if ((bVar9 & 0xdf) == 0x49) {
            bVar9 = param_2[4];
            if ((ulonglong)bVar9 == 0) {
              pcVar13 = "te_";
              goto LAB_14001b28e;
            }
            if ((bVar9 & 0xdf) == 0x54) {
              bVar9 = param_2[5];
              if ((ulonglong)bVar9 == 0) {
                pcVar13 = "e_";
                goto LAB_14001b28e;
              }
              if ((bVar9 & 0xdf) == 0x45) {
                uVar10 = (ulonglong)param_2[6];
                if (uVar10 == 0) {
                  pcVar13 = "_";
                  goto LAB_14001b28e;
                }
                if (uVar10 == 0x5f) goto LAB_14001b2a2;
                pcVar8 = &DAT_1400fd2b0 + uVar10;
                pcVar13 = "_";
              }
              else {
                pcVar8 = &DAT_1400fd2b0 + bVar9;
                pcVar13 = "e_";
              }
            }
            else {
              pcVar8 = &DAT_1400fd2b0 + bVar9;
              pcVar13 = "te_";
            }
          }
          else {
            pcVar8 = &DAT_1400fd2b0 + bVar9;
            pcVar13 = "ite_";
          }
        }
        else {
          pcVar8 = &DAT_1400fd2b0 + bVar9;
          pcVar13 = "lite_";
        }
      }
      else {
        pcVar8 = &DAT_1400fd2b0 + bVar9;
        pcVar13 = "qlite_";
      }
    }
    else {
      pcVar8 = &DAT_1400fd2b0 + bVar9;
      pcVar13 = "sqlite_";
    }
    cVar2 = *pcVar8;
  }
LAB_14001b28e:
  if (cVar2 != (&DAT_1400fd2b0)[(byte)*pcVar13]) {
    return 0;
  }
LAB_14001b2a2:
  lVar15 = 7;
  do {
    bVar9 = param_2[lVar15];
    if (bVar9 == "sqlite_schema"[lVar15]) {
      if ((ulonglong)bVar9 == 0) {
        pcVar13 = "sqlite_master";
        goto LAB_14001b334;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_schema"[lVar15]])
    goto code_r0x00014001b2da;
    lVar15 = lVar15 + 1;
  } while( true );
LAB_14001a9f0:
  uVar10 = uVar10 + 1;
  if (uVar10 == (longlong)*(int *)(param_1 + 0x28)) goto LAB_14001a9f9;
  goto LAB_14001a9a2;
code_r0x00014001aa37:
  lVar15 = *(longlong *)(param_1 + 0x20);
  uVar10 = 0;
LAB_14001aa3d:
  lVar4 = *(longlong *)(lVar15 + 0x18 + (uVar10 & 0xffffffff) * 0x20);
  puVar14 = (uint *)(lVar4 + 8);
  if (*(longlong *)(lVar4 + 0x18) == 0) {
    puVar12 = (uint *)(lVar4 + 0xc);
    puVar5 = puVar14;
  }
  else {
    bVar9 = *param_2;
    if (bVar9 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = 0;
      pbVar6 = param_2;
      do {
        pbVar6 = pbVar6 + 1;
        uVar3 = ((byte)(&DAT_1400fd2b0)[bVar9] + uVar3) * -0x61c8864f;
        bVar9 = *pbVar6;
      } while (bVar9 != 0);
    }
    puVar12 = (uint *)(*(longlong *)(lVar4 + 0x18) + ((ulonglong)uVar3 % (ulonglong)*puVar14) * 0x10
                      );
    puVar5 = puVar12;
  }
  uVar3 = *puVar12;
  puVar12 = (uint *)&DAT_14011eb38;
  if (uVar3 != 0) {
    puVar5 = puVar5 + 2;
LAB_14001ab15:
    puVar5 = *(uint **)puVar5;
    uVar3 = uVar3 - 1;
    lVar4 = 0;
    do {
      bVar9 = *(byte *)(*(longlong *)(puVar5 + 6) + lVar4);
      if (bVar9 == param_2[lVar4]) {
        if ((ulonglong)bVar9 == 0) {
          puVar12 = puVar5;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[param_2[lVar4]]) goto LAB_14001ab60;
      lVar4 = lVar4 + 1;
    } while( true );
  }
LAB_14001ab69:
  if (*(longlong *)(puVar12 + 4) != 0) {
    return *(longlong *)(puVar12 + 4);
  }
  cVar2 = '\0';
  if (param_2 == (byte *)0x0) {
    return 0;
  }
  bVar9 = *param_2;
  if ((ulonglong)bVar9 == 0) {
    pcVar13 = "sqlite_";
  }
  else {
    if ((bVar9 & 0xdf) == 0x53) {
      bVar9 = param_2[1];
      if ((ulonglong)bVar9 == 0) {
        pcVar13 = "qlite_";
        goto LAB_14001b0b6;
      }
      if ((bVar9 & 0xdf) == 0x51) {
        bVar9 = param_2[2];
        if ((ulonglong)bVar9 == 0) {
          pcVar13 = "lite_";
          goto LAB_14001b0b6;
        }
        if ((bVar9 & 0xdf) == 0x4c) {
          bVar9 = param_2[3];
          if ((ulonglong)bVar9 == 0) {
            pcVar13 = "ite_";
            goto LAB_14001b0b6;
          }
          if ((bVar9 & 0xdf) == 0x49) {
            bVar9 = param_2[4];
            if ((ulonglong)bVar9 == 0) {
              pcVar13 = "te_";
              goto LAB_14001b0b6;
            }
            if ((bVar9 & 0xdf) == 0x54) {
              bVar9 = param_2[5];
              if ((ulonglong)bVar9 == 0) {
                pcVar13 = "e_";
                goto LAB_14001b0b6;
              }
              if ((bVar9 & 0xdf) == 0x45) {
                uVar7 = (ulonglong)param_2[6];
                if (uVar7 == 0) {
                  pcVar13 = "_";
                  goto LAB_14001b0b6;
                }
                if (uVar7 == 0x5f) goto LAB_14001b0c7;
                pcVar8 = &DAT_1400fd2b0 + uVar7;
                pcVar13 = "_";
              }
              else {
                pcVar8 = &DAT_1400fd2b0 + bVar9;
                pcVar13 = "e_";
              }
            }
            else {
              pcVar8 = &DAT_1400fd2b0 + bVar9;
              pcVar13 = "te_";
            }
          }
          else {
            pcVar8 = &DAT_1400fd2b0 + bVar9;
            pcVar13 = "ite_";
          }
        }
        else {
          pcVar8 = &DAT_1400fd2b0 + bVar9;
          pcVar13 = "lite_";
        }
      }
      else {
        pcVar8 = &DAT_1400fd2b0 + bVar9;
        pcVar13 = "qlite_";
      }
    }
    else {
      pcVar8 = &DAT_1400fd2b0 + bVar9;
      pcVar13 = "sqlite_";
    }
    cVar2 = *pcVar8;
  }
LAB_14001b0b6:
  if (cVar2 != (&DAT_1400fd2b0)[(byte)*pcVar13]) {
    return 0;
  }
LAB_14001b0c7:
  if ((int)uVar10 != 1) {
    lVar15 = 7;
    do {
      bVar9 = param_2[lVar15];
      if (bVar9 == "sqlite_schema"[lVar15]) {
        if ((ulonglong)bVar9 == 0) goto code_r0x00014001b1d7;
      }
      else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_schema"[lVar15]]) {
        return 0;
      }
      lVar15 = lVar15 + 1;
    } while( true );
  }
  lVar4 = 7;
  do {
    bVar9 = param_2[lVar4];
    if (bVar9 == "sqlite_temp_schema"[lVar4]) {
      if ((ulonglong)bVar9 == 0) goto LAB_14001b179;
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_temp_schema"[lVar4]])
    goto code_r0x00014001b107;
    lVar4 = lVar4 + 1;
  } while( true );
LAB_14001ab60:
  if (uVar3 == 0) goto LAB_14001ab69;
  goto LAB_14001ab15;
code_r0x00014001b1d7:
  pcVar13 = "sqlite_master";
  goto LAB_14001b334;
code_r0x00014001b107:
  lVar4 = 7;
  do {
    bVar9 = param_2[lVar4];
    if (bVar9 == "sqlite_schema"[lVar4]) {
      if ((ulonglong)bVar9 == 0) goto LAB_14001b179;
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_schema"[lVar4]]) break;
    lVar4 = lVar4 + 1;
  } while( true );
  lVar4 = 7;
  do {
    bVar9 = param_2[lVar4];
    if (bVar9 == "sqlite_master"[lVar4]) {
      if ((ulonglong)bVar9 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_master"[lVar4]]) {
      return 0;
    }
    lVar4 = lVar4 + 1;
  } while( true );
LAB_14001b179:
  lVar15 = *(longlong *)(lVar15 + 0x38);
  puVar14 = (uint *)(lVar15 + 8);
  if (*(longlong *)(lVar15 + 0x18) == 0) {
    puVar5 = (uint *)(lVar15 + 0xc);
  }
  else {
    puVar14 = (uint *)(*(longlong *)(lVar15 + 0x18) + (0x55f9aa32U % (ulonglong)*puVar14) * 0x10);
    puVar5 = puVar14;
  }
  uVar3 = *puVar5;
  puVar5 = (uint *)&DAT_14011eb38;
  if (uVar3 == 0) {
LAB_14001b24e:
    return *(longlong *)(puVar5 + 4);
  }
  puVar14 = puVar14 + 2;
LAB_14001b203:
  puVar14 = *(uint **)puVar14;
  uVar3 = uVar3 - 1;
  lVar15 = 0;
  do {
    bVar9 = *(byte *)(*(longlong *)(puVar14 + 6) + lVar15);
    if (bVar9 == "sqlite_temp_master"[lVar15]) {
      if ((ulonglong)bVar9 == 0) {
        puVar5 = puVar14;
        goto LAB_14001b24e;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_temp_master"[lVar15]]) break;
    lVar15 = lVar15 + 1;
  } while( true );
  if (uVar3 == 0) goto LAB_14001b24e;
  goto LAB_14001b203;
LAB_14001acd0:
  if (uVar3 == 0) goto LAB_14001acd9;
  goto LAB_14001ac89;
LAB_14001adb5:
  if (uVar3 == 0) goto LAB_14001adbe;
  goto LAB_14001ad81;
LAB_14001aeb0:
  if (uVar3 == 0) goto code_r0x00014001aeb4;
  goto LAB_14001ae6a;
code_r0x00014001aeb4:
  puVar11 = (uint *)&DAT_14011eb38;
LAB_14001aec0:
  if (*(longlong *)(puVar11 + 4) != 0) {
    return *(longlong *)(puVar11 + 4);
  }
  lVar4 = lVar4 + 1;
  if (lVar4 == *(int *)(param_1 + 0x28)) goto LAB_14001aeda;
  goto LAB_14001adf0;
code_r0x00014001b2da:
  lVar15 = 7;
  do {
    bVar9 = param_2[lVar15];
    if (bVar9 == "sqlite_temp_schema"[lVar15]) {
      if ((ulonglong)bVar9 == 0) break;
    }
    else if ((&DAT_1400fd2b0)[bVar9] != (&DAT_1400fd2b0)[(byte)"sqlite_temp_schema"[lVar15]]) {
      return 0;
    }
    lVar15 = lVar15 + 1;
  } while( true );
  pcVar13 = "sqlite_temp_master";
  puVar14 = puVar5;
LAB_14001b334:
  lVar15 = FUN_14004e290(puVar14,(byte *)pcVar13);
  return lVar15;
}

