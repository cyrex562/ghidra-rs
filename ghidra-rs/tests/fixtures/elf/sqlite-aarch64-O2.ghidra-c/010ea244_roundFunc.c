
void roundFunc(long *param_1,int param_2,long *param_3)

{
  ushort uVar1;
  uint uVar2;
  int iVar3;
  c_char *s;
  usize uVar4;
  long lVar5;
  undefined8 *puVar6;
  double *pdVar7;
  double dVar8;
  double dVar9;
  double local_28;
  
  if (param_2 == 2) {
    puVar6 = (undefined8 *)param_3[1];
    uVar1 = *(ushort *)(puVar6 + 1);
    if ((1L << ((ulong)uVar1 & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
      return;
    }
    if ((uVar1 & 0x24) == 0) {
      if ((uVar1 >> 3 & 1) == 0) {
        if (((uVar1 & 0x12) == 0) || (puVar6[2] == 0)) {
          uVar2 = 0;
        }
        else {
          uVar2 = memIntValue(puVar6);
        }
      }
      else {
        uVar2 = doubleToInt64(*puVar6);
      }
    }
    else {
      uVar2 = (uint)*puVar6;
    }
    uVar2 = uVar2 & ((int)uVar2 >> 0x1f ^ 0xffffffffU);
    if (0x1d < (int)uVar2) {
      uVar2 = 0x1e;
    }
  }
  else {
    uVar2 = 0;
  }
  pdVar7 = (double *)*param_3;
  uVar1 = *(ushort *)(pdVar7 + 1);
  if ((1L << ((ulong)uVar1 & 0x3f) & 0xaaaaaaaaaaaaaaaaU) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if ((uVar1 & 0x24) == 0) {
        if ((uVar1 & 0x12) == 0) {
          dVar9 = 0.0;
        }
        else {
          dVar9 = (double)memRealValue(pdVar7);
        }
      }
      else {
        dVar9 = (double)(long)*pdVar7;
      }
    }
    else {
      dVar9 = *pdVar7;
    }
    if (ABS(dVar9) <= 4503599627370496.0) {
      if (uVar2 == 0) {
        dVar8 = -0.5;
        if (0.0 <= dVar9) {
          dVar8 = 0.5;
        }
        dVar9 = (double)(long)(dVar9 + dVar8);
      }
      else {
        s = (c_char *)sqlite3_mprintf(dVar9,&DAT_01003241,uVar2);
        if (s == (c_char *)0x0) {
          lVar5 = *param_1;
          if ((*(ushort *)(lVar5 + 8) & 0x2400) == 0) {
            *(undefined2 *)(lVar5 + 8) = 1;
          }
          else {
            vdbeMemClearExternAndSetNull();
            lVar5 = *param_1;
          }
          lVar5 = *(long *)(lVar5 + 0x28);
          *(undefined4 *)((long)param_1 + 0x24) = 7;
          if (*(char *)(lVar5 + 99) != '\0') {
            return;
          }
          if (*(char *)(lVar5 + 100) != '\0') {
            return;
          }
          *(undefined1 *)(lVar5 + 99) = 1;
          if (0 < *(int *)(lVar5 + 0xdc)) {
            *(undefined4 *)(lVar5 + 400) = 1;
          }
          *(undefined2 *)(lVar5 + 0x19c) = 0;
          *(int *)(lVar5 + 0x198) = *(int *)(lVar5 + 0x198) + 1;
          if (*(long *)(lVar5 + 0x158) == 0) {
            return;
          }
          *(undefined4 *)(*(long *)(lVar5 + 0x158) + 0x18) = 7;
          return;
        }
        uVar4 = strlen(s);
        sqlite3AtoF(s,&local_28,(uint)uVar4 & 0x3fffffff,1);
        if (sqlite3Config != 0) {
          iVar3 = (*DAT_01118580)(s);
          sqlite3Stat = sqlite3Stat - iVar3;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(s);
        dVar9 = local_28;
      }
    }
    pdVar7 = (double *)*param_1;
    if (((ulong)pdVar7[1] & 0x2400) == 0) {
      *(undefined2 *)(pdVar7 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(pdVar7);
    }
    if (!NAN(dVar9)) {
      *pdVar7 = dVar9;
      *(undefined2 *)(pdVar7 + 1) = 8;
    }
  }
  return;
}

