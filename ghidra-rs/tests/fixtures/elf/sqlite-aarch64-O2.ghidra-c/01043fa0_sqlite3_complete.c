
bool sqlite3_complete(byte *param_1)

{
  byte bVar1;
  char *pcVar2;
  int iVar3;
  long lVar4;
  byte *pbVar5;
  char *pcVar6;
  ulong uVar7;
  byte bVar8;
  char cVar9;
  ulong uVar10;
  byte *pbVar11;
  uint uVar12;
  ulong uVar13;
  
  uVar7 = 0;
  do {
    bVar8 = *param_1;
    uVar13 = (ulong)bVar8;
    uVar12 = (uint)bVar8;
    lVar4 = 0;
    pbVar11 = param_1;
    switch(uVar13) {
    case 0:
switchD_010440a4_caseD_0:
      return (int)uVar7 == 1;
    default:
      if ((sqlite3CtypeMap[uVar13] & 0x46) != 0) {
        lVar4 = 0;
        pbVar11 = param_1 + -1;
        do {
          pbVar5 = pbVar11 + 2;
          pbVar11 = pbVar11 + 1;
          lVar4 = lVar4 + 1;
        } while ((sqlite3CtypeMap[*pbVar5] & 0x46) != 0);
        uVar10 = (ulong)(uVar12 - 0x43);
        if (uVar12 - 0x43 < 0x32) {
          if ((1L << (uVar10 & 0x3f) & 0x100000001U) == 0) {
            iVar3 = (int)lVar4;
            if ((1L << (uVar10 & 0x3f) & 0x400000004U) == 0) {
              if ((1L << (uVar10 & 0x3f) & 0x2000000020000U) == 0) goto LAB_01044894;
              if (iVar3 == 4) {
                if ((bVar8 & 0xdf) == 0x54) {
                  bVar1 = param_1[1];
                  if (bVar1 == 0) {
                    pbVar5 = &DAT_01002a08;
                    cVar9 = '\0';
                    goto LAB_0104454c;
                  }
                  if ((bVar1 & 0xdf) != 0x45) {
                    pcVar2 = sqlite3UpperToLower + bVar1;
                    pbVar5 = &DAT_01002a08;
                    goto LAB_01044548;
                  }
                  bVar1 = param_1[2];
                  if (bVar1 == 0) {
                    pbVar5 = &DAT_01002a09;
                    cVar9 = '\0';
                    goto LAB_0104454c;
                  }
                  if ((bVar1 & 0xdf) != 0x4d) {
                    pcVar2 = sqlite3UpperToLower + bVar1;
                    pbVar5 = &DAT_01002a09;
                    goto LAB_01044548;
                  }
                  bVar1 = param_1[3];
                  if (bVar1 == 0) {
                    pbVar5 = &DAT_01002a0a;
                    cVar9 = '\0';
                    goto LAB_0104454c;
                  }
                  if ((bVar1 & 0xdf) != 0x50) {
                    pcVar2 = sqlite3UpperToLower + bVar1;
                    pbVar5 = &DAT_01002a0a;
                    goto LAB_01044548;
                  }
                }
                else {
                  pcVar2 = sqlite3UpperToLower + uVar13;
                  pbVar5 = &DAT_01002a07;
LAB_01044548:
                  cVar9 = *pcVar2;
LAB_0104454c:
                  if (cVar9 != sqlite3UpperToLower[*pbVar5]) {
                    if (lVar4 != 9) goto LAB_01044894;
                    goto LAB_01044564;
                  }
                }
              }
              else {
                if (iVar3 != 9) {
                  if (iVar3 != 7) goto LAB_01044894;
                  if ((bVar8 & 0xdf) == 0x54) {
                    bVar8 = param_1[1];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002994;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x52) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002994;
                      goto LAB_010447fc;
                    }
                    bVar8 = param_1[2];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002995;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x49) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002995;
                      goto LAB_010447fc;
                    }
                    bVar8 = param_1[3];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002996;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x47) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002996;
                      goto LAB_010447fc;
                    }
                    bVar8 = param_1[4];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002997;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x47) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002997;
                      goto LAB_010447fc;
                    }
                    bVar8 = param_1[5];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002998;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x45) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002998;
                      goto LAB_010447fc;
                    }
                    bVar8 = param_1[6];
                    if (bVar8 == 0) {
                      cVar9 = '\0';
                      pbVar5 = (byte *)0x1002999;
                      goto LAB_01044800;
                    }
                    if ((bVar8 & 0xdf) != 0x52) {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pbVar5 = (byte *)0x1002999;
                      goto LAB_010447fc;
                    }
                  }
                  else {
                    pcVar2 = sqlite3UpperToLower + uVar13;
                    pbVar5 = (byte *)0x1002993;
LAB_010447fc:
                    cVar9 = *pcVar2;
LAB_01044800:
                    if (cVar9 != sqlite3UpperToLower[*pbVar5]) goto LAB_01044894;
                  }
                  lVar4 = 6;
                  goto switchD_010440a4_caseD_3b;
                }
LAB_01044564:
                if ((bVar8 & 0xdf) == 0x54) {
                  bVar8 = param_1[1];
                  if (bVar8 != 0) {
                    if ((bVar8 & 0xdf) == 0x45) {
                      bVar8 = param_1[2];
                      if (bVar8 == 0) {
                        cVar9 = '\0';
                        pcVar6 = "mporary";
                        goto LAB_01044878;
                      }
                      if ((bVar8 & 0xdf) == 0x4d) {
                        bVar8 = param_1[3];
                        if (bVar8 == 0) {
                          cVar9 = '\0';
                          pcVar6 = "porary";
                          goto LAB_01044878;
                        }
                        if ((bVar8 & 0xdf) == 0x50) {
                          bVar8 = param_1[4];
                          if (bVar8 == 0) {
                            cVar9 = '\0';
                            pcVar6 = "orary";
                            goto LAB_01044878;
                          }
                          if ((bVar8 & 0xdf) == 0x4f) {
                            bVar8 = param_1[5];
                            if (bVar8 == 0) {
                              cVar9 = '\0';
                              pcVar6 = "rary";
                              goto LAB_01044878;
                            }
                            if ((bVar8 & 0xdf) == 0x52) {
                              bVar8 = param_1[6];
                              if (bVar8 == 0) {
                                cVar9 = '\0';
                                pcVar6 = "ary";
                                goto LAB_01044878;
                              }
                              if ((bVar8 & 0xdf) == 0x41) {
                                bVar8 = param_1[7];
                                if (bVar8 == 0) {
                                  cVar9 = '\0';
                                  pcVar6 = "ry";
                                  goto LAB_01044878;
                                }
                                if ((bVar8 & 0xdf) == 0x52) {
                                  bVar8 = param_1[8];
                                  if (bVar8 == 0) {
                                    cVar9 = '\0';
                                    pcVar6 = "y";
                                    goto LAB_01044878;
                                  }
                                  if ((bVar8 & 0xdf) == 0x59) goto LAB_01044888;
                                  pcVar2 = sqlite3UpperToLower + bVar8;
                                  pcVar6 = "y";
                                }
                                else {
                                  pcVar2 = sqlite3UpperToLower + bVar8;
                                  pcVar6 = "ry";
                                }
                              }
                              else {
                                pcVar2 = sqlite3UpperToLower + bVar8;
                                pcVar6 = "ary";
                              }
                            }
                            else {
                              pcVar2 = sqlite3UpperToLower + bVar8;
                              pcVar6 = "rary";
                            }
                          }
                          else {
                            pcVar2 = sqlite3UpperToLower + bVar8;
                            pcVar6 = "orary";
                          }
                        }
                        else {
                          pcVar2 = sqlite3UpperToLower + bVar8;
                          pcVar6 = "porary";
                        }
                      }
                      else {
                        pcVar2 = sqlite3UpperToLower + bVar8;
                        pcVar6 = "mporary";
                      }
                    }
                    else {
                      pcVar2 = sqlite3UpperToLower + bVar8;
                      pcVar6 = "emporary";
                    }
                    goto LAB_01044874;
                  }
                  cVar9 = '\0';
                  pcVar6 = "emporary";
                }
                else {
                  pcVar2 = sqlite3UpperToLower + uVar13;
                  pcVar6 = "temporary";
LAB_01044874:
                  cVar9 = *pcVar2;
                }
LAB_01044878:
                if (cVar9 != sqlite3UpperToLower[(byte)*pcVar6]) goto LAB_01044894;
              }
LAB_01044888:
              lVar4 = 5;
              goto switchD_010440a4_caseD_3b;
            }
            if (iVar3 != 7) {
              if (iVar3 != 3) goto LAB_01044894;
              if ((bVar8 & 0xdf) == 0x45) {
                bVar8 = param_1[1];
                if (bVar8 == 0) {
                  pbVar5 = &DAT_010038c8;
                  cVar9 = '\0';
                  goto LAB_01044480;
                }
                if ((bVar8 & 0xdf) != 0x4e) {
                  pcVar2 = sqlite3UpperToLower + bVar8;
                  pbVar5 = &DAT_010038c8;
                  goto LAB_0104447c;
                }
                bVar8 = param_1[2];
                if (bVar8 == 0) {
                  pbVar5 = &DAT_010038c9;
                  cVar9 = '\0';
                  goto LAB_01044480;
                }
                if ((bVar8 & 0xdf) != 0x44) {
                  pcVar2 = sqlite3UpperToLower + bVar8;
                  pbVar5 = &DAT_010038c9;
                  goto LAB_0104447c;
                }
              }
              else {
                pcVar2 = sqlite3UpperToLower + uVar13;
                pbVar5 = &DAT_010038c7;
LAB_0104447c:
                cVar9 = *pcVar2;
LAB_01044480:
                if (cVar9 != sqlite3UpperToLower[*pbVar5]) goto LAB_01044894;
              }
              lVar4 = 7;
              goto switchD_010440a4_caseD_3b;
            }
            if ((uVar12 & 0xffffffdf) == 0x45) {
              bVar8 = param_1[1];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "xplain";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x58) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "xplain";
                goto LAB_010447b8;
              }
              bVar8 = param_1[2];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "plain";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x50) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "plain";
                goto LAB_010447b8;
              }
              bVar8 = param_1[3];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "lain";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x4c) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "lain";
                goto LAB_010447b8;
              }
              bVar8 = param_1[4];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "ain";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x41) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "ain";
                goto LAB_010447b8;
              }
              bVar8 = param_1[5];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "in";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x49) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "in";
                goto LAB_010447b8;
              }
              bVar8 = param_1[6];
              if (bVar8 == 0) {
                cVar9 = '\0';
                pcVar6 = "n";
                goto LAB_010447bc;
              }
              if ((bVar8 & 0xdf) != 0x4e) {
                pcVar2 = sqlite3UpperToLower + bVar8;
                pcVar6 = "n";
                goto LAB_010447b8;
              }
            }
            else {
              pcVar2 = sqlite3UpperToLower + uVar13;
              pcVar6 = "explain";
LAB_010447b8:
              cVar9 = *pcVar2;
LAB_010447bc:
              if (cVar9 != sqlite3UpperToLower[(byte)*pcVar6]) goto LAB_01044894;
            }
            lVar4 = 3;
            goto switchD_010440a4_caseD_3b;
          }
          if (lVar4 != 6) goto LAB_01044894;
          if ((uVar12 & 0xffffffdf) == 0x43) {
            bVar8 = param_1[1];
            if (bVar8 == 0) {
              cVar9 = '\0';
              pcVar6 = "reate";
              goto LAB_01044708;
            }
            if ((bVar8 & 0xdf) != 0x52) {
              pcVar2 = sqlite3UpperToLower + bVar8;
              pcVar6 = "reate";
              goto LAB_01044704;
            }
            bVar8 = param_1[2];
            if (bVar8 == 0) {
              cVar9 = '\0';
              pcVar6 = "eate";
              goto LAB_01044708;
            }
            if ((bVar8 & 0xdf) != 0x45) {
              pcVar2 = sqlite3UpperToLower + bVar8;
              pcVar6 = "eate";
              goto LAB_01044704;
            }
            bVar8 = param_1[3];
            if (bVar8 == 0) {
              cVar9 = '\0';
              pcVar6 = "ate";
              goto LAB_01044708;
            }
            if ((bVar8 & 0xdf) != 0x41) {
              pcVar2 = sqlite3UpperToLower + bVar8;
              pcVar6 = "ate";
              goto LAB_01044704;
            }
            bVar8 = param_1[4];
            if (bVar8 == 0) {
              cVar9 = '\0';
              pcVar6 = "te";
              goto LAB_01044708;
            }
            if ((bVar8 & 0xdf) != 0x54) {
              pcVar2 = sqlite3UpperToLower + bVar8;
              pcVar6 = "te";
              goto LAB_01044704;
            }
            bVar8 = param_1[5];
            if (bVar8 == 0) {
              cVar9 = '\0';
              pcVar6 = "e";
              goto LAB_01044708;
            }
            if ((bVar8 & 0xdf) != 0x45) {
              pcVar2 = sqlite3UpperToLower + bVar8;
              pcVar6 = "e";
              goto LAB_01044704;
            }
          }
          else {
            pcVar2 = sqlite3UpperToLower + uVar13;
            pcVar6 = "create";
LAB_01044704:
            cVar9 = *pcVar2;
LAB_01044708:
            if (cVar9 != sqlite3UpperToLower[(byte)*pcVar6]) goto LAB_01044894;
          }
          lVar4 = 4;
          goto switchD_010440a4_caseD_3b;
        }
LAB_01044894:
      }
      break;
    case 9:
    case 10:
    case 0xc:
    case 0xd:
    case 0x20:
switchD_010440a4_caseD_9:
      lVar4 = 1;
      goto switchD_010440a4_caseD_3b;
    case 0x22:
    case 0x27:
    case 0x60:
      do {
        param_1 = param_1 + 1;
        bVar8 = *param_1;
        if (bVar8 == 0) break;
      } while (bVar8 != uVar12);
      pbVar11 = param_1;
      if (bVar8 == 0) {
        return false;
      }
      break;
    case 0x2d:
      if (param_1[1] == 0x2d) {
        bVar8 = 0x2d;
        while (pbVar11 = param_1, bVar8 != 10) {
          param_1 = param_1 + 1;
          bVar8 = *param_1;
          if (bVar8 == 0) goto switchD_010440a4_caseD_0;
        }
        goto switchD_010440a4_caseD_9;
      }
      break;
    case 0x2f:
      if (param_1[1] == 0x2a) {
        pbVar11 = param_1 + 3;
        do {
          if (pbVar11[-1] == 0x2a) {
            if (*pbVar11 == 0x2f) goto switchD_010440a4_caseD_9;
          }
          else if (pbVar11[-1] == 0) {
            return false;
          }
          pbVar11 = pbVar11 + 1;
        } while( true );
      }
      break;
    case 0x3b:
      goto switchD_010440a4_caseD_3b;
    case 0x5b:
      do {
        pbVar11 = pbVar11 + 1;
        if (*pbVar11 == 0) {
          return false;
        }
      } while (*pbVar11 != 0x5d);
    }
    lVar4 = 2;
switchD_010440a4_caseD_3b:
    param_1 = pbVar11 + 1;
    uVar7 = (ulong)(byte)sqlite3_complete_trans[lVar4 + uVar7 * 8];
  } while( true );
}

