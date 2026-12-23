
bool FUN_140015eb0(byte *param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte *pbVar4;
  ulonglong uVar5;
  char *pcVar6;
  longlong lVar7;
  char cVar8;
  int iVar9;
  longlong lVar10;
  ulonglong uVar11;
  char *pcVar12;
  byte *pbVar13;
  
  bVar2 = 0;
LAB_140015f1c:
  pcVar6 = "create";
  bVar3 = *param_1;
  uVar11 = (ulonglong)bVar3;
  switch(uVar11) {
  case 0:
switchD_140015f32_caseD_0:
    return bVar2 == 1;
  default:
    lVar7 = 2;
    if (((&DAT_1400fd560)[uVar11] & 0x46) == 0) break;
    pbVar4 = param_1 + -1;
    lVar10 = 0;
    do {
      pbVar13 = pbVar4 + 2;
      pbVar4 = pbVar4 + 1;
      lVar10 = lVar10 + 1;
    } while (((&DAT_1400fd560)[*pbVar13] & 0x46) != 0);
    uVar5 = (ulonglong)(bVar3 - 0x43);
    if (0x31 < bVar3 - 0x43) goto LAB_140015f09;
    if ((0x100000001U >> (uVar5 & 0x3f) & 1) == 0) {
      iVar9 = (int)lVar10;
      if ((0x400000004U >> (uVar5 & 0x3f) & 1) != 0) {
        pcVar6 = "explain";
        if (iVar9 == 7) {
          if ((bVar3 & 0xdf) == 0x45) {
            uVar11 = (ulonglong)param_1[1];
            cVar8 = '\0';
            if (uVar11 == 0) {
              pcVar6 = "xplain";
            }
            else {
              pcVar6 = (char *)(byte *)0x1400fdb43;
              if ((param_1[1] & 0xdf) != 0x58) {
LAB_140016524:
                pcVar12 = &DAT_1400fd2b0 + uVar11;
                goto LAB_1400165ca;
              }
              uVar11 = (ulonglong)param_1[2];
              if (uVar11 == 0) {
                pcVar6 = "plain";
              }
              else {
                pcVar6 = "plain";
                if ((param_1[2] & 0xdf) != 0x50) {
LAB_1400165c0:
                  pcVar12 = &DAT_1400fd2b0 + uVar11;
                  goto LAB_1400165ca;
                }
                uVar11 = (ulonglong)param_1[3];
                pcVar6 = (char *)(byte *)0x1400fdb45;
                if (uVar11 != 0) {
                  if ((param_1[3] & 0xdf) != 0x4c) goto LAB_140016524;
                  uVar11 = (ulonglong)param_1[4];
                  if (uVar11 == 0) {
                    pcVar6 = "ain";
                  }
                  else {
                    pcVar6 = "ain";
                    if ((param_1[4] & 0xdf) != 0x41) goto LAB_1400165c0;
                    uVar11 = (ulonglong)param_1[5];
                    pcVar6 = (char *)(byte *)0x1400fdb47;
                    if (uVar11 != 0) {
                      if ((param_1[5] & 0xdf) != 0x49) goto LAB_140016524;
                      bVar3 = param_1[6];
                      pcVar6 = "n";
                      if ((ulonglong)bVar3 != 0) {
                        if ((bVar3 & 0xdf) == 0x4e) {
                          lVar7 = 3;
LAB_140016436:
                          goto LAB_140015f09;
                        }
                        pcVar12 = &DAT_1400fd2b0 + bVar3;
                        pcVar6 = "n";
                        goto LAB_1400165ca;
                      }
                    }
                  }
                }
              }
            }
          }
          else {
            pcVar12 = &DAT_1400fd2b0 + uVar11;
LAB_1400165ca:
            cVar8 = *pcVar12;
          }
          if (cVar8 == (&DAT_1400fd2b0)[(byte)*pcVar6]) {
            lVar7 = 3;
          }
          goto LAB_140015f09;
        }
        pbVar13 = &DAT_1400fdb3e;
        if (iVar9 != 3) goto LAB_140015f09;
        if ((bVar3 & 0xdf) == 0x45) {
          bVar3 = param_1[1];
          cVar8 = '\0';
          if ((ulonglong)bVar3 == 0) {
            pbVar13 = &DAT_1400fdb3f;
            goto LAB_140016541;
          }
          if ((bVar3 & 0xdf) != 0x4e) {
            pcVar6 = &DAT_1400fd2b0 + bVar3;
            pbVar13 = &DAT_1400fdb3f;
            goto LAB_14001653c;
          }
          bVar3 = param_1[2];
          pbVar13 = &DAT_1400fdb40;
          if ((ulonglong)bVar3 == 0) goto LAB_140016541;
          if ((bVar3 & 0xdf) != 0x44) {
            pcVar6 = &DAT_1400fd2b0 + bVar3;
            pbVar13 = &DAT_1400fdb40;
            goto LAB_14001653c;
          }
        }
        else {
          pcVar6 = &DAT_1400fd2b0 + uVar11;
LAB_14001653c:
          cVar8 = *pcVar6;
LAB_140016541:
          if (cVar8 != (&DAT_1400fd2b0)[*pbVar13]) goto LAB_140015f09;
        }
        lVar7 = 7;
        goto LAB_140015f09;
      }
      if ((0x2000000020000U >> (uVar5 & 0x3f) & 1) == 0) goto LAB_140015f09;
      pbVar13 = &DAT_1400fdb2f;
      if (iVar9 == 4) {
        if ((bVar3 & 0xdf) == 0x54) {
          bVar1 = param_1[1];
          cVar8 = '\0';
          if ((ulonglong)bVar1 == 0) {
            pbVar13 = &DAT_1400fdb30;
            goto LAB_140016610;
          }
          if ((bVar1 & 0xdf) != 0x45) {
            pcVar6 = &DAT_1400fd2b0 + bVar1;
            pbVar13 = &DAT_1400fdb30;
            goto LAB_14001660d;
          }
          bVar1 = param_1[2];
          if ((ulonglong)bVar1 == 0) {
            pbVar13 = &DAT_1400fdb31;
            goto LAB_140016610;
          }
          if ((bVar1 & 0xdf) != 0x4d) {
            pcVar6 = &DAT_1400fd2b0 + bVar1;
            pbVar13 = &DAT_1400fdb31;
            goto LAB_14001660d;
          }
          bVar1 = param_1[3];
          pbVar13 = &DAT_1400fdb32;
          if ((ulonglong)bVar1 == 0) goto LAB_140016610;
          if ((bVar1 & 0xdf) != 0x50) {
            pcVar6 = &DAT_1400fd2b0 + bVar1;
            pbVar13 = &DAT_1400fdb32;
            goto LAB_14001660d;
          }
        }
        else {
          pcVar6 = &DAT_1400fd2b0 + uVar11;
LAB_14001660d:
          cVar8 = *pcVar6;
LAB_140016610:
          if (cVar8 != (&DAT_1400fd2b0)[*pbVar13]) {
            if (lVar10 != 9) goto LAB_140015f09;
            goto LAB_140016665;
          }
        }
        lVar7 = 5;
        goto LAB_140015f09;
      }
      if (iVar9 != 9) {
        if (iVar9 != 7) goto LAB_140015f09;
        if ((bVar3 & 0xdf) != 0x54) {
          pcVar12 = &DAT_1400fd2b0 + uVar11;
          pcVar6 = "trigger";
          goto LAB_1400167fc;
        }
        uVar11 = (ulonglong)param_1[1];
        cVar8 = '\0';
        pcVar6 = "rigger";
        if (uVar11 != 0) {
          if ((param_1[1] & 0xdf) != 0x52) goto LAB_140016570;
          bVar3 = param_1[2];
          if ((ulonglong)bVar3 == 0) {
            pcVar6 = "igger";
          }
          else {
            if ((bVar3 & 0xdf) != 0x49) {
              pcVar12 = &DAT_1400fd2b0 + bVar3;
              pcVar6 = "igger";
              goto LAB_1400167fc;
            }
            uVar11 = (ulonglong)param_1[3];
            if (uVar11 == 0) {
              pcVar6 = "gger";
            }
            else {
              pcVar6 = "gger";
              if ((param_1[3] & 0xdf) == 0x47) {
                uVar11 = (ulonglong)param_1[4];
                if (uVar11 == 0) {
                  pcVar6 = "ger";
                  goto LAB_140016801;
                }
                pcVar6 = "ger";
                if ((param_1[4] & 0xdf) != 0x47) goto LAB_140016570;
                bVar3 = param_1[5];
                if ((ulonglong)bVar3 == 0) {
                  pcVar6 = "er";
                  goto LAB_140016801;
                }
                if ((bVar3 & 0xdf) == 0x45) {
                  bVar3 = param_1[6];
                  pcVar6 = "r";
                  if ((ulonglong)bVar3 == 0) goto LAB_140016801;
                  if ((bVar3 & 0xdf) == 0x52) {
                    lVar7 = 6;
                    goto LAB_140016436;
                  }
                  pcVar12 = &DAT_1400fd2b0 + bVar3;
                  pcVar6 = "r";
                }
                else {
                  pcVar12 = &DAT_1400fd2b0 + bVar3;
                  pcVar6 = "er";
                }
              }
              else {
LAB_140016570:
                pcVar12 = &DAT_1400fd2b0 + uVar11;
              }
LAB_1400167fc:
              cVar8 = *pcVar12;
            }
          }
        }
LAB_140016801:
        if (cVar8 == (&DAT_1400fd2b0)[(byte)*pcVar6]) {
          lVar7 = 6;
        }
        goto LAB_140015f09;
      }
LAB_140016665:
      pcVar6 = "temporary";
      if ((bVar3 & 0xdf) == 0x54) {
        bVar3 = param_1[1];
        cVar8 = '\0';
        if ((ulonglong)bVar3 == 0) {
          pcVar6 = "emporary";
        }
        else {
          if ((bVar3 & 0xdf) != 0x45) {
            pcVar12 = &DAT_1400fd2b0 + bVar3;
            pcVar6 = "emporary";
            goto LAB_1400167c5;
          }
          uVar11 = (ulonglong)param_1[2];
          if (uVar11 == 0) {
            pcVar6 = "mporary";
          }
          else {
            pcVar6 = "mporary";
            if ((param_1[2] & 0xdf) != 0x4d) {
LAB_1400167bb:
              pcVar12 = &DAT_1400fd2b0 + uVar11;
              goto LAB_1400167c5;
            }
            uVar11 = (ulonglong)param_1[3];
            if (uVar11 == 0) {
              pcVar6 = "porary";
            }
            else {
              pcVar6 = "porary";
              if ((param_1[3] & 0xdf) != 0x50) goto LAB_1400167bb;
              uVar11 = (ulonglong)param_1[4];
              if (uVar11 == 0) {
                pcVar6 = "orary";
              }
              else {
                pcVar6 = "orary";
                if ((param_1[4] & 0xdf) != 0x4f) goto LAB_1400167bb;
                bVar3 = param_1[5];
                if ((ulonglong)bVar3 != 0) {
                  if ((bVar3 & 0xdf) == 0x52) {
                    bVar3 = param_1[6];
                    if ((ulonglong)bVar3 == 0) {
                      pcVar6 = "ary";
                      goto LAB_1400167ca;
                    }
                    if ((bVar3 & 0xdf) == 0x41) {
                      bVar3 = param_1[7];
                      if ((ulonglong)bVar3 == 0) {
                        pcVar6 = "ry";
                        goto LAB_1400167ca;
                      }
                      if ((bVar3 & 0xdf) == 0x52) {
                        bVar3 = param_1[8];
                        pcVar6 = "y";
                        if ((ulonglong)bVar3 == 0) goto LAB_1400167ca;
                        if ((bVar3 & 0xdf) == 0x59) {
                          lVar7 = 5;
                          goto LAB_140015f09;
                        }
                        pcVar12 = &DAT_1400fd2b0 + bVar3;
                        pcVar6 = "y";
                      }
                      else {
                        pcVar12 = &DAT_1400fd2b0 + bVar3;
                        pcVar6 = "ry";
                      }
                    }
                    else {
                      pcVar12 = &DAT_1400fd2b0 + bVar3;
                      pcVar6 = "ary";
                    }
                  }
                  else {
                    pcVar12 = &DAT_1400fd2b0 + bVar3;
                    pcVar6 = "rary";
                  }
                  goto LAB_1400167c5;
                }
                pcVar6 = "rary";
              }
            }
          }
        }
      }
      else {
        pcVar12 = &DAT_1400fd2b0 + uVar11;
LAB_1400167c5:
        cVar8 = *pcVar12;
      }
LAB_1400167ca:
      if (cVar8 == (&DAT_1400fd2b0)[(byte)*pcVar6]) {
        lVar7 = 5;
      }
      goto LAB_140015f09;
    }
    if (lVar10 != 6) goto LAB_140015f09;
    if ((bVar3 & 0xdf) == 0x43) {
      bVar3 = param_1[1];
      cVar8 = '\0';
      if ((ulonglong)bVar3 == 0) {
        pcVar6 = "reate";
        goto LAB_1400168a7;
      }
      if ((bVar3 & 0xdf) != 0x52) {
        pcVar12 = &DAT_1400fd2b0 + bVar3;
        pcVar6 = "reate";
        goto LAB_1400168a2;
      }
      bVar3 = param_1[2];
      if ((ulonglong)bVar3 == 0) {
        pcVar6 = "eate";
        goto LAB_1400168a7;
      }
      if ((bVar3 & 0xdf) != 0x45) {
        pcVar12 = &DAT_1400fd2b0 + bVar3;
        pcVar6 = "eate";
        goto LAB_1400168a2;
      }
      bVar3 = param_1[3];
      if ((ulonglong)bVar3 == 0) {
        pcVar6 = "ate";
        goto LAB_1400168a7;
      }
      if ((bVar3 & 0xdf) != 0x41) {
        pcVar12 = &DAT_1400fd2b0 + bVar3;
        pcVar6 = "ate";
        goto LAB_1400168a2;
      }
      bVar3 = param_1[4];
      if ((ulonglong)bVar3 == 0) {
        pcVar6 = "te";
        goto LAB_1400168a7;
      }
      if ((bVar3 & 0xdf) != 0x54) {
        pcVar12 = &DAT_1400fd2b0 + bVar3;
        pcVar6 = "te";
        goto LAB_1400168a2;
      }
      bVar3 = param_1[5];
      pcVar6 = "e";
      if ((ulonglong)bVar3 == 0) goto LAB_1400168a7;
      if ((bVar3 & 0xdf) != 0x45) {
        pcVar12 = &DAT_1400fd2b0 + bVar3;
        pcVar6 = "e";
        goto LAB_1400168a2;
      }
    }
    else {
      pcVar12 = &DAT_1400fd2b0 + uVar11;
LAB_1400168a2:
      cVar8 = *pcVar12;
LAB_1400168a7:
      if (cVar8 != (&DAT_1400fd2b0)[(byte)*pcVar6]) goto LAB_140015f09;
    }
    lVar7 = 4;
    goto LAB_140015f09;
  case 9:
  case 10:
  case 0xc:
  case 0xd:
  case 0x20:
switchD_140015f32_caseD_9:
    lVar7 = 1;
    break;
  case 0x22:
  case 0x27:
  case 0x60:
    do {
      bVar1 = param_1[1];
      param_1 = param_1 + 1;
      if (bVar1 == 0) break;
    } while (bVar1 != bVar3);
    lVar7 = 2;
    pbVar4 = param_1;
    if (bVar1 == 0) {
      return false;
    }
    goto LAB_140015f09;
  case 0x2d:
    lVar7 = 2;
    if (param_1[1] == 0x2d) {
      bVar3 = 0x2d;
      while (bVar3 != 10) {
        bVar3 = param_1[1];
        param_1 = param_1 + 1;
        if (bVar3 == 0) goto switchD_140015f32_caseD_0;
      }
      goto switchD_140015f32_caseD_9;
    }
    break;
  case 0x2f:
    lVar7 = 2;
    if (param_1[1] == 0x2a) {
      pbVar4 = param_1 + 3;
      do {
        if (pbVar4[-1] == 0x2a) {
          if (*pbVar4 == 0x2f) goto LAB_1400161c5;
        }
        else if (pbVar4[-1] == 0) {
          return false;
        }
        pbVar4 = pbVar4 + 1;
      } while( true );
    }
    break;
  case 0x3b:
    lVar7 = 0;
    pbVar4 = param_1;
    goto LAB_140015f09;
  case 0x5b:
    do {
      pbVar4 = param_1 + 1;
      if (*pbVar4 == 0) {
        return false;
      }
      param_1 = param_1 + 1;
    } while (*pbVar4 != 0x5d);
    lVar7 = 2;
  }
  pbVar4 = param_1;
  goto LAB_140015f09;
LAB_1400161c5:
  lVar7 = 1;
LAB_140015f09:
  bVar2 = (&DAT_1400fdae0)[lVar7 + (ulonglong)bVar2 * 8];
  param_1 = pbVar4 + 1;
  goto LAB_140015f1c;
}

