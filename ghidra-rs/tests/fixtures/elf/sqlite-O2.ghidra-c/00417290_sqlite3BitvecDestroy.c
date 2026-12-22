
void sqlite3BitvecDestroy(long param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  long *plVar10;
  long *plVar11;
  long *plVar12;
  undefined8 *puVar13;
  long *plVar14;
  long *plVar15;
  long *plVar16;
  long *plVar17;
  long *plVar18;
  
  if (param_1 == 0) {
    return;
  }
  if (*(int *)(param_1 + 8) != 0) {
    plVar16 = (long *)(param_1 + 0x10);
    do {
      lVar1 = *plVar16;
      if (lVar1 != 0) {
        if (*(int *)(lVar1 + 8) != 0) {
          plVar14 = (long *)(lVar1 + 0x10);
          do {
            lVar2 = *plVar14;
            if (lVar2 != 0) {
              if (*(int *)(lVar2 + 8) != 0) {
                plVar18 = (long *)(lVar2 + 0x10);
                do {
                  lVar3 = *plVar18;
                  if (lVar3 != 0) {
                    if (*(int *)(lVar3 + 8) != 0) {
                      plVar17 = (long *)(lVar3 + 0x10);
                      do {
                        lVar4 = *plVar17;
                        if (lVar4 != 0) {
                          if (*(int *)(lVar4 + 8) != 0) {
                            plVar15 = (long *)(lVar4 + 0x10);
                            do {
                              lVar5 = *plVar15;
                              if (lVar5 != 0) {
                                if (*(int *)(lVar5 + 8) != 0) {
                                  plVar10 = (long *)(lVar5 + 0x10);
                                  do {
                                    lVar6 = *plVar10;
                                    if (lVar6 != 0) {
                                      if (*(int *)(lVar6 + 8) != 0) {
                                        plVar11 = (long *)(lVar6 + 0x10);
                                        do {
                                          lVar7 = *plVar11;
                                          if (lVar7 != 0) {
                                            if (*(int *)(lVar7 + 8) != 0) {
                                              plVar12 = (long *)(lVar7 + 0x10);
                                              do {
                                                lVar8 = *plVar12;
                                                if (lVar8 != 0) {
                                                  if (*(int *)(lVar8 + 8) != 0) {
                                                    puVar13 = (undefined8 *)(lVar8 + 0x10);
                                                    do {
                                                      uVar9 = *puVar13;
                                                      puVar13 = puVar13 + 1;
                                                      sqlite3BitvecDestroy(uVar9);
                                                    } while ((undefined8 *)(lVar8 + 0x200) !=
                                                             puVar13);
                                                  }
                                                  sqlite3_free(lVar8);
                                                }
                                                plVar12 = plVar12 + 1;
                                              } while (plVar12 != (long *)(lVar7 + 0x200));
                                            }
                                            sqlite3_free(lVar7);
                                          }
                                          plVar11 = plVar11 + 1;
                                        } while (plVar11 != (long *)(lVar6 + 0x200));
                                      }
                                      sqlite3_free(lVar6);
                                    }
                                    plVar10 = plVar10 + 1;
                                  } while (plVar10 != (long *)(lVar5 + 0x200));
                                }
                                sqlite3_free(lVar5);
                              }
                              plVar15 = plVar15 + 1;
                            } while (plVar15 != (long *)(lVar4 + 0x200));
                          }
                          sqlite3_free(lVar4);
                        }
                        plVar17 = plVar17 + 1;
                      } while (plVar17 != (long *)(lVar3 + 0x200));
                    }
                    sqlite3_free(lVar3);
                  }
                  plVar18 = plVar18 + 1;
                } while (plVar18 != (long *)(lVar2 + 0x200));
              }
              sqlite3_free(lVar2);
            }
            plVar14 = plVar14 + 1;
          } while (plVar14 != (long *)(lVar1 + 0x200));
        }
        sqlite3_free(lVar1);
      }
      plVar16 = plVar16 + 1;
    } while (plVar16 != (long *)(param_1 + 0x200));
  }
  sqlite3_free(param_1);
  return;
}

