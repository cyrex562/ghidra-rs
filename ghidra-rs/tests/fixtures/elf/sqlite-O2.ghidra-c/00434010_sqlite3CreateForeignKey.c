
void sqlite3CreateForeignKey
               (undefined8 *param_1,int *param_2,undefined8 *param_3,int *param_4,undefined2 param_5
               )

{
  int *piVar1;
  long *plVar2;
  byte bVar3;
  short sVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  long *plVar8;
  undefined8 uVar9;
  char *__s;
  undefined8 uVar10;
  undefined8 uVar11;
  int iVar12;
  long lVar13;
  long *plVar14;
  void *pvVar15;
  long *plVar16;
  undefined8 *puVar17;
  size_t sVar18;
  long lVar19;
  long *plVar20;
  undefined1 *__dest;
  long lVar21;
  undefined1 *puVar22;
  int iVar23;
  int *piVar24;
  long *local_70;
  
  uVar6 = *param_1;
  lVar7 = param_1[0x27];
  if ((lVar7 == 0) || (*(char *)((long)param_1 + 0x10c) == '\x01')) {
LAB_0043422f:
    if (param_2 != (int *)0x0) {
LAB_004341c0:
      exprListDeleteNN(uVar6,param_2);
    }
joined_r0x0043423d:
    if (param_4 == (int *)0x0) {
      return;
    }
  }
  else {
    if (param_2 == (int *)0x0) {
      iVar12 = *(short *)(lVar7 + 0x36) + -1;
      if (-1 < iVar12) {
        if (param_4 != (int *)0x0) {
          if (*param_4 == 1) {
            lVar13 = 1;
            lVar21 = (ulong)*(uint *)(param_3 + 1) + 0x51;
            iVar12 = 1;
            goto LAB_004340a2;
          }
          sqlite3ErrorMsg(param_1,"foreign key on %s should reference only one column of table %T",
                          *(undefined8 *)((long)iVar12 * 0x10 + *(long *)(lVar7 + 8)),param_3);
          goto LAB_0043425e;
        }
        plVar14 = (long *)sqlite3DbMallocZero(uVar6,(ulong)*(uint *)(param_3 + 1) + 0x51);
        if (plVar14 == (long *)0x0) {
          return;
        }
        lVar21 = 0x50;
        iVar12 = 1;
        goto LAB_00434114;
      }
      goto joined_r0x0043423d;
    }
    iVar12 = *param_2;
    if (param_4 == (int *)0x0) {
      lVar21 = ((long)iVar12 + 4) * 0x10;
      plVar14 = (long *)sqlite3DbMallocZero(uVar6,lVar21 + 1 + (ulong)*(uint *)(param_3 + 1));
      if (plVar14 == (long *)0x0) goto LAB_00434263;
LAB_00434114:
      pvVar15 = (void *)((long)plVar14 + lVar21);
      lVar21 = *(long *)(lVar7 + 0x48);
      *plVar14 = lVar7;
      plVar14[1] = lVar21;
      plVar14[2] = (long)pvVar15;
      if (((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) &&
         (puVar17 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x20), puVar17 != (undefined8 *)0x0))
      {
        uVar10 = *param_3;
        uVar11 = param_3[1];
        uVar9 = param_1[0x31];
        *puVar17 = pvVar15;
        puVar17[3] = uVar9;
        puVar17[1] = uVar10;
        puVar17[2] = uVar11;
        param_1[0x31] = puVar17;
      }
      pvVar15 = memcpy(pvVar15,(void *)*param_3,(ulong)*(uint *)(param_3 + 1));
      *(undefined1 *)((long)pvVar15 + (ulong)*(uint *)(param_3 + 1)) = 0;
      sqlite3Dequote(pvVar15);
      iVar5 = *(int *)(param_3 + 1);
      *(int *)(plVar14 + 5) = iVar12;
      if (param_2 == (int *)0x0) {
        *(int *)(plVar14 + 8) = *(short *)(lVar7 + 0x36) + -1;
        if ((param_4 != (int *)0x0) && (0 < iVar12)) goto LAB_0043445f;
      }
      else if (0 < iVar12) {
        sVar4 = *(short *)(lVar7 + 0x36);
        lVar21 = *(long *)(param_2 + 4);
        local_70 = (long *)(param_2 + 4);
        if (0 < sVar4) {
          plVar16 = plVar14 + 8;
          plVar2 = plVar16 + (long)iVar12 * 2;
          plVar8 = *(long **)(lVar7 + 8);
LAB_004342e3:
          iVar23 = 0;
          plVar20 = plVar8;
LAB_004342f0:
          lVar13 = 0;
          do {
            bVar3 = *(byte *)(*plVar20 + lVar13);
            if (bVar3 == *(byte *)(lVar21 + lVar13)) {
              if (bVar3 == 0) {
                *(int *)plVar16 = iVar23;
                if ((*(byte *)((long)param_1 + 0x10c) < 2) ||
                   (plVar20 = (long *)param_1[0x31], plVar20 == (long *)0x0))
                goto joined_r0x004343ee;
                goto LAB_004343dd;
              }
            }
            else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*(byte *)(lVar21 + lVar13)])
            goto LAB_004343a0;
            lVar13 = lVar13 + 1;
          } while( true );
        }
LAB_0043419f:
        sqlite3ErrorMsg(param_1,"unknown column \"%s\" in foreign key definition",lVar21);
        sqlite3DbFreeNN(uVar6,plVar14);
        goto LAB_004341c0;
      }
LAB_004341f4:
      *(undefined1 *)((long)plVar14 + 0x2c) = 0;
      *(undefined2 *)((long)plVar14 + 0x2d) = param_5;
      plVar16 = (long *)sqlite3HashInsert(*(long *)(lVar7 + 0x60) + 0x50,plVar14[2],plVar14);
      if (plVar14 == plVar16) {
        sqlite3OomFault(uVar6,plVar14);
        sqlite3DbFreeNN();
      }
      else {
        if (plVar16 != (long *)0x0) {
          plVar14[3] = (long)plVar16;
          plVar16[4] = (long)plVar14;
        }
        *(long **)(lVar7 + 0x48) = plVar14;
      }
      goto LAB_0043422f;
    }
    lVar13 = (long)*param_4;
    if (*param_4 == iVar12) {
      lVar19 = (long)iVar12;
      lVar21 = (ulong)*(uint *)(param_3 + 1) + 1 + (lVar19 + 4) * 0x10;
      if (0 < iVar12) {
LAB_004340a2:
        piVar24 = param_4 + 4;
        piVar1 = piVar24 + lVar13 * 6;
        do {
          while (*(char **)piVar24 != (char *)0x0) {
            sVar18 = strlen(*(char **)piVar24);
            piVar24 = piVar24 + 6;
            lVar21 = lVar21 + (ulong)((uint)sVar18 & 0x3fffffff) + 1;
            if (piVar1 == piVar24) goto LAB_004340ec;
          }
          piVar24 = piVar24 + 6;
          lVar21 = lVar21 + 1;
        } while (piVar1 != piVar24);
LAB_004340ec:
        plVar14 = (long *)sqlite3DbMallocZero(uVar6,lVar21);
        if (plVar14 == (long *)0x0) goto LAB_0043422f;
        lVar19 = (long)iVar12;
LAB_0043410c:
        lVar21 = (lVar19 + 4) * 0x10;
        goto LAB_00434114;
      }
      plVar14 = (long *)sqlite3DbMallocZero(uVar6,lVar21);
      if (plVar14 != (long *)0x0) goto LAB_0043410c;
      goto LAB_004341c0;
    }
    sqlite3ErrorMsg(param_1,
                    "number of columns in foreign key does not match the number of columns in the referenced table"
                   );
    exprListDeleteNN(uVar6,param_2);
  }
LAB_0043425e:
  param_2 = param_4;
LAB_00434263:
  exprListDeleteNN(uVar6,param_2);
  return;
LAB_004343a0:
  iVar23 = iVar23 + 1;
  plVar20 = plVar20 + 2;
  if (iVar23 == sVar4) goto LAB_0043419f;
  goto LAB_004342f0;
  while (plVar20 = (long *)plVar20[3], plVar20 != (long *)0x0) {
LAB_004343dd:
    if (lVar21 == *plVar20) {
      *plVar20 = (long)plVar16;
      break;
    }
  }
joined_r0x004343ee:
  if (plVar2 == plVar16 + 2) goto LAB_004343f4;
  plVar16 = plVar16 + 2;
  local_70 = local_70 + 3;
  lVar21 = *local_70;
  goto LAB_004342e3;
LAB_004343f4:
  if (param_4 != (int *)0x0) {
LAB_0043445f:
    piVar24 = param_4 + 4;
    __dest = (undefined1 *)((long)pvVar15 + (ulong)(iVar5 + 1));
    plVar16 = plVar14;
    do {
      __s = *(char **)piVar24;
      if (__s == (char *)0x0) {
        lVar21 = 1;
        sVar18 = 0;
        puVar22 = __dest;
      }
      else {
        sVar18 = strlen(__s);
        sVar18 = (size_t)((uint)sVar18 & 0x3fffffff);
        lVar21 = sVar18 + 1;
        puVar22 = __dest + sVar18;
      }
      plVar16[9] = (long)__dest;
      if (1 < *(byte *)((long)param_1 + 0x10c)) {
        for (puVar17 = (undefined8 *)param_1[0x31]; puVar17 != (undefined8 *)0x0;
            puVar17 = (undefined8 *)puVar17[3]) {
          if (__s == (char *)*puVar17) {
            *puVar17 = __dest;
            break;
          }
        }
      }
      memcpy(__dest,__s,sVar18);
      piVar24 = piVar24 + 6;
      plVar16 = plVar16 + 2;
      *puVar22 = 0;
      __dest = __dest + lVar21;
    } while (plVar16 != plVar14 + (long)iVar12 * 2);
  }
  goto LAB_004341f4;
}

