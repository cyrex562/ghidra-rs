
ulong memjrnlWrite(long *param_1,____const_u8 param_2,int param_3,long param_4)

{
  bool bVar1;
  int iVar2;
  long lVar3;
  uint uVar4;
  uint uVar5;
  long lVar6;
  int iVar7;
  int iVar8;
  ulong uVar9;
  undefined8 *puVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  long lVar14;
  usize len;
  long *plVar15;
  undefined8 *puVar16;
  long *plVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long lVar21;
  
  uVar4 = *(uint *)((long)param_1 + 0xc);
  if (((int)uVar4 < 1) || (param_4 + param_3 <= (long)(ulong)uVar4)) {
    if (0 < param_3) {
      lVar13 = param_1[3];
      do {
        iVar8 = (int)param_1[1];
        lVar14 = (long)iVar8;
        puVar16 = (undefined8 *)param_1[4];
        lVar3 = 0;
        if (lVar14 != 0) {
          lVar3 = lVar13 / lVar14;
        }
        lVar13 = lVar13 - lVar3 * lVar14;
        iVar7 = iVar8 - (int)lVar13;
        iVar2 = param_3;
        if (iVar7 <= param_3) {
          iVar2 = iVar7;
        }
        if (lVar13 == 0) {
          iVar7 = sqlite3_initialize();
          if (iVar8 + 8 < 1) {
            return 0xc0a;
          }
          if (iVar7 != 0) {
            return 0xc0a;
          }
          puVar10 = (undefined8 *)sqlite3Malloc(iVar8 + 8);
          if (puVar10 == (undefined8 *)0x0) {
            return 0xc0a;
          }
          *puVar10 = 0;
          if (puVar16 == (undefined8 *)0x0) {
            param_1[2] = (long)puVar10;
          }
          else {
            *puVar16 = puVar10;
          }
          param_1[4] = (long)puVar10;
          puVar16 = puVar10;
        }
        len = (usize)iVar2;
        memcpyFast((____u8)((long)puVar16 + lVar13 + 8),param_2,len);
        iVar8 = param_3 - iVar2;
        param_2 = param_2 + len;
        lVar13 = param_1[3] + len;
        param_1[3] = lVar13;
        bVar1 = iVar2 <= param_3;
        param_3 = iVar8;
      } while (iVar8 != 0 && bVar1);
    }
    uVar9 = 0;
  }
  else {
    lVar13 = param_1[8];
    lVar3 = param_1[9];
    lVar11 = param_1[6];
    lVar20 = param_1[5];
    lVar19 = param_1[4];
    lVar21 = param_1[7];
    uVar5 = *(uint *)(param_1 + 7);
    lVar18 = *param_1;
    lVar6 = param_1[1];
    param_1[5] = 0;
    param_1[4] = 0;
    param_1[7] = 0;
    param_1[6] = 0;
    plVar17 = (long *)param_1[2];
    lVar14 = param_1[3];
    param_1[9] = 0;
    param_1[8] = 0;
    param_1[1] = 0;
    *param_1 = 0;
    param_1[3] = 0;
    param_1[2] = 0;
    uVar9 = (**(code **)(lVar13 + 0x28))(lVar13,lVar3,param_1,uVar5 & 0x1087f7f,0);
    if ((int)uVar9 == 0) {
      if (plVar17 != (long *)0x0) {
        lVar12 = 0;
        plVar15 = plVar17;
        iVar8 = (int)lVar6;
        do {
          iVar2 = (int)lVar14 - (int)lVar12;
          if (lVar12 + iVar8 <= lVar14) {
            iVar2 = iVar8;
          }
          uVar9 = (**(code **)(*param_1 + 0x18))(param_1,plVar15 + 1,iVar2,lVar12);
          if ((int)uVar9 != 0) {
            lVar12 = *param_1;
            goto joined_r0x01051cc0;
          }
          plVar15 = (long *)*plVar15;
          lVar12 = lVar12 + iVar2;
          iVar8 = iVar2;
        } while (plVar15 != (long *)0x0);
        do {
          plVar15 = (long *)*plVar17;
          if (sqlite3Config != 0) {
            iVar8 = (*DAT_01118580)(plVar17);
            sqlite3Stat = sqlite3Stat - iVar8;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(plVar17);
          plVar17 = plVar15;
        } while (plVar15 != (long *)0x0);
      }
                    /* WARNING: Could not recover jumptable at 0x01051cb0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar9 = (**(code **)(*param_1 + 0x18))(param_1,param_2,param_3,param_4);
      return uVar9;
    }
    lVar12 = *param_1;
joined_r0x01051cc0:
    if (lVar12 != 0) {
      uVar9 = uVar9 & 0xffffffff;
      (**(code **)(lVar12 + 8))(param_1);
    }
    *param_1 = lVar18;
    *(int *)(param_1 + 1) = (int)lVar6;
    *(uint *)((long)param_1 + 0xc) = uVar4;
    param_1[2] = (long)plVar17;
    param_1[3] = lVar14;
    param_1[5] = lVar20;
    param_1[4] = lVar19;
    param_1[6] = lVar11;
    param_1[7] = lVar21;
    param_1[8] = lVar13;
    param_1[9] = lVar3;
  }
  return uVar9;
}

