
undefined8 sqlite3VdbeMemStringify(double *param_1,char param_2,char param_3)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  size_t sVar5;
  undefined8 uVar6;
  double dVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  undefined8 *puVar11;
  ulong uVar12;
  undefined8 *puVar13;
  long lVar14;
  long in_FS_OFFSET;
  double dVar15;
  undefined8 local_68;
  undefined8 *local_60;
  undefined8 local_58;
  uint local_50;
  undefined2 local_4c;
  undefined2 uStack_4a;
  undefined8 local_48 [2];
  char local_34 [4];
  long lStack_30;
  
  lStack_30 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)(param_1 + 4) < 0x20) {
    iVar8 = sqlite3VdbeMemGrow(param_1,0x20,0);
    if (iVar8 != 0) {
      *(undefined1 *)((long)param_1 + 10) = 0;
      uVar6 = 7;
      goto LAB_004256f2;
    }
    puVar13 = (undefined8 *)param_1[2];
    uVar2 = *(ushort *)(param_1 + 1);
  }
  else {
    puVar13 = (undefined8 *)param_1[3];
    uVar2 = *(ushort *)(param_1 + 1) & 0x2d;
    param_1[2] = (double)puVar13;
    *(ushort *)(param_1 + 1) = uVar2;
  }
  if ((uVar2 & 4) == 0) {
    local_68 = 0;
    local_58 = 0x20;
    local_50 = 0;
    local_4c = 0;
    if ((uVar2 & 0x20) == 0) {
      dVar15 = *param_1;
    }
    else {
      dVar15 = (double)(long)*param_1;
    }
    local_60 = puVar13;
    sqlite3_str_appendf(dVar15,&local_68,"%!.15g");
    *(undefined1 *)((long)puVar13 + (ulong)local_50) = 0;
  }
  else {
    dVar15 = *param_1;
    dVar7 = dVar15;
    if (((long)dVar15 < 0) && (dVar15 != -0.0)) {
      dVar7 = (double)-(long)dVar15;
    }
    local_34[1] = 0;
    puVar11 = local_48;
    iVar8 = 0x14;
    do {
      iVar9 = iVar8;
      iVar8 = iVar9 + -1;
      *(char *)((long)puVar11 + 0x14) = SUB81(dVar7,0) + (char)((ulong)dVar7 / 10) * -10 + '0';
      bVar1 = 9 < (ulong)dVar7;
      dVar7 = (double)((ulong)dVar7 / 10);
      puVar11 = (undefined8 *)((long)puVar11 + -1);
    } while (bVar1);
    iVar4 = iVar8;
    if ((long)dVar15 < 0) {
      iVar4 = iVar9 + -2;
      *(undefined1 *)((long)local_48 + (long)iVar8) = 0x2d;
      iVar9 = iVar8;
    }
    lVar14 = (long)iVar9;
    puVar11 = (undefined8 *)((long)local_48 + lVar14);
    uVar3 = 0x15 - iVar4;
    if (uVar3 < 8) {
      if ((uVar3 & 4) == 0) {
        if ((uVar3 != 0) && (*(undefined1 *)puVar13 = *(undefined1 *)puVar11, (uVar3 & 2) != 0)) {
          *(undefined2 *)((long)puVar13 + ((ulong)uVar3 - 2)) =
               *(undefined2 *)((long)local_48 + (ulong)uVar3 + lVar14 + -2);
        }
      }
      else {
        *(undefined4 *)puVar13 = *(undefined4 *)puVar11;
        *(undefined4 *)((long)puVar13 + ((ulong)uVar3 - 4)) =
             *(undefined4 *)((long)local_48 + (ulong)uVar3 + lVar14 + -4);
      }
    }
    else {
      *puVar13 = *puVar11;
      *(undefined8 *)((long)puVar13 + ((ulong)uVar3 - 8)) =
           *(undefined8 *)((long)local_48 + (ulong)uVar3 + lVar14 + -8);
      lVar14 = (long)puVar13 - ((ulong)(puVar13 + 1) & 0xfffffffffffffff8);
      uVar3 = uVar3 + (int)lVar14 & 0xfffffff8;
      if (7 < uVar3) {
        uVar10 = 0;
        do {
          uVar12 = (ulong)uVar10;
          uVar10 = uVar10 + 8;
          *(undefined8 *)(((ulong)(puVar13 + 1) & 0xfffffffffffffff8) + uVar12) =
               *(undefined8 *)((long)puVar11 + (uVar12 - lVar14));
        } while (uVar10 < uVar3);
      }
    }
  }
  sVar5 = strlen((char *)param_1[2]);
  *(undefined1 *)((long)param_1 + 10) = 1;
  *(uint *)((long)param_1 + 0xc) = (uint)sVar5 & 0x3fffffff;
  uVar2 = *(ushort *)(param_1 + 1) & 0xffd3;
  if (param_3 == '\0') {
    uVar2 = *(ushort *)(param_1 + 1);
  }
  *(ushort *)(param_1 + 1) = uVar2 | 0x202;
  if (param_2 != '\x01') {
    sqlite3VdbeMemTranslate(param_1,param_2);
  }
  uVar6 = 0;
LAB_004256f2:
  if (lStack_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

