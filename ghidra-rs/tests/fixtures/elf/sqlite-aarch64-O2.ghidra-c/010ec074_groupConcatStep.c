
void groupConcatStep(long *param_1,int param_2,long *param_3)

{
  uint uVar1;
  undefined4 uVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  ____const_u8 puVar8;
  uint uVar9;
  int *piVar10;
  ulong uVar11;
  ulong uVar12;
  undefined8 *puVar13;
  ulong uVar14;
  long lVar15;
  
  if ((1L << ((ulong)*(ushort *)(*param_3 + 8) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
    return;
  }
  if ((*(ushort *)(param_1[2] + 8) >> 0xd & 1) == 0) {
    lVar7 = createAggContext(param_1,0x30);
  }
  else {
    lVar7 = *(long *)(param_1[2] + 0x10);
  }
  if (lVar7 == 0) {
    return;
  }
  iVar6 = *(int *)(lVar7 + 0x14);
  *(undefined4 *)(lVar7 + 0x14) = *(undefined4 *)(*(long *)(*param_1 + 0x28) + 0x88);
  if (param_2 == 1) {
    if (iVar6 == 0) {
      *(undefined4 *)(lVar7 + 0x24) = 1;
    }
    else {
      if ((ulong)*(uint *)(lVar7 + 0x18) + 1 < (ulong)*(uint *)(lVar7 + 0x10)) {
        iVar6 = 1;
      }
      else {
        iVar6 = sqlite3StrAccumEnlarge(lVar7,1);
        if (iVar6 < 1) goto LAB_010ec348;
      }
      uVar9 = iVar6 + 1;
      do {
        uVar1 = *(uint *)(lVar7 + 0x18);
        uVar9 = uVar9 - 1;
        *(uint *)(lVar7 + 0x18) = uVar1 + 1;
        *(undefined1 *)(*(long *)(lVar7 + 8) + (ulong)uVar1) = 0x2c;
      } while (1 < uVar9);
    }
    goto LAB_010ec348;
  }
  piVar10 = (int *)param_3[1];
  if (iVar6 == 0) {
    uVar3 = *(ushort *)(piVar10 + 2);
    if (((uVar3 >> 1 & 1) == 0) || (*(char *)((long)piVar10 + 10) != '\x01')) {
      if ((uVar3 >> 4 & 1) == 0) {
        if ((uVar3 & 1) == 0) {
          iVar6 = valueBytes(piVar10,1);
        }
        else {
          iVar6 = 0;
        }
      }
      else {
        iVar6 = piVar10[3];
        if ((uVar3 >> 0xe & 1) != 0) {
          iVar6 = *piVar10 + iVar6;
        }
      }
    }
    else {
      iVar6 = piVar10[3];
    }
    *(int *)(lVar7 + 0x24) = iVar6;
    goto LAB_010ec348;
  }
  if ((((*(ushort *)(piVar10 + 2) ^ 0xffff) & 0x202) == 0) &&
     (*(char *)((long)piVar10 + 10) == '\x01')) {
    puVar8 = *(____const_u8 *)(piVar10 + 4);
    uVar3 = *(ushort *)(piVar10 + 2);
joined_r0x010ec20c:
    uVar9 = (uint)uVar3;
    if ((uVar3 >> 1 & 1) == 0) goto LAB_010ec224;
LAB_010ec210:
    uVar9 = (uint)uVar3;
    if (*(char *)((long)piVar10 + 10) != '\x01') goto LAB_010ec224;
    iVar6 = piVar10[3];
  }
  else {
    if ((*(ushort *)(piVar10 + 2) & 1) != 0) {
      puVar8 = (____const_u8)0x0;
      uVar3 = *(ushort *)(piVar10 + 2);
      goto joined_r0x010ec20c;
    }
    puVar8 = (____const_u8)valueToText(piVar10,1);
    piVar10 = (int *)param_3[1];
    uVar3 = *(ushort *)(piVar10 + 2);
    uVar9 = (uint)uVar3;
    if ((uVar3 >> 1 & 1) != 0) goto LAB_010ec210;
LAB_010ec224:
    if ((uVar9 >> 4 & 1) == 0) {
      if ((uVar9 & 1) == 0) {
        iVar6 = valueBytes(piVar10,1);
      }
      else {
        iVar6 = 0;
      }
    }
    else {
      iVar6 = piVar10[3];
      if ((uVar9 >> 0xe & 1) != 0) {
        iVar6 = *piVar10 + iVar6;
      }
    }
  }
  if (puVar8 == (____const_u8)0x0) {
    iVar6 = 0;
  }
  else {
    uVar1 = *(uint *)(lVar7 + 0x18);
    uVar9 = uVar1 + iVar6;
    if (uVar9 < *(uint *)(lVar7 + 0x10)) {
      if (iVar6 != 0) {
        *(uint *)(lVar7 + 0x18) = uVar9;
        memcpyFast((____u8)(*(long *)(lVar7 + 8) + (ulong)uVar1),puVar8,(long)iVar6);
      }
    }
    else {
      enlargeAndAppend(lVar7,puVar8,iVar6);
    }
  }
  lVar15 = *(long *)(lVar7 + 0x28);
  if (iVar6 == *(int *)(lVar7 + 0x24)) {
    if (lVar15 == 0) goto LAB_010ec348;
LAB_010ec2e0:
    iVar4 = *(int *)(lVar7 + 0x20);
    iVar5 = sqlite3_initialize();
    if ((iVar5 == 0) && (lVar15 = sqlite3Realloc(lVar15,(long)iVar4 << 2), lVar15 != 0)) {
LAB_010ec2fc:
      if (0 < (int)*(uint *)(lVar7 + 0x20)) {
        *(int *)(lVar15 + (ulong)*(uint *)(lVar7 + 0x20) * 4 + -4) = iVar6;
      }
      *(long *)(lVar7 + 0x28) = lVar15;
      goto LAB_010ec348;
    }
  }
  else {
    if (lVar15 != 0) goto LAB_010ec2e0;
    iVar4 = *(int *)(lVar7 + 0x20);
    iVar5 = sqlite3_initialize();
    if ((iVar5 == 0) && (lVar15 = sqlite3Malloc((long)iVar4 * 4 + 4), lVar15 != 0)) {
      uVar9 = *(uint *)(lVar7 + 0x20);
      uVar11 = (ulong)(uVar9 - 1);
      if (uVar9 - 1 != 0 && 0 < (int)uVar9) {
        uVar2 = *(undefined4 *)(lVar7 + 0x24);
        if (uVar9 < 9) {
          uVar12 = 0;
        }
        else {
          uVar12 = uVar11 & 0x7ffffff8;
          puVar13 = (undefined8 *)(lVar15 + 0x10);
          uVar14 = uVar11 & 0x7ffffff8;
          do {
            uVar14 = uVar14 - 8;
            puVar13[-1] = CONCAT44(uVar2,uVar2);
            puVar13[-2] = CONCAT44(uVar2,uVar2);
            puVar13[1] = CONCAT44(uVar2,uVar2);
            *puVar13 = CONCAT44(uVar2,uVar2);
            puVar13 = puVar13 + 4;
          } while (uVar14 != 0);
          if (uVar12 == uVar11) goto LAB_010ec2fc;
        }
        do {
          uVar14 = uVar12 + 1;
          *(undefined4 *)(lVar15 + uVar12 * 4) = uVar2;
          uVar12 = uVar14;
        } while (uVar11 != uVar14);
      }
      goto LAB_010ec2fc;
    }
  }
  *(undefined1 *)(lVar7 + 0x1c) = 7;
  if (*(int *)(lVar7 + 0x14) != 0) {
    sqlite3_str_reset(lVar7);
  }
LAB_010ec348:
  piVar10 = (int *)*param_3;
  uVar3 = *(ushort *)(piVar10 + 2);
  *(int *)(lVar7 + 0x20) = *(int *)(lVar7 + 0x20) + 1;
  if ((((uVar3 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)piVar10 + 10) == '\x01')) {
    puVar8 = *(____const_u8 *)(piVar10 + 4);
    uVar3 = *(ushort *)(piVar10 + 2);
  }
  else if ((uVar3 & 1) == 0) {
    puVar8 = (____const_u8)valueToText(piVar10,1);
    piVar10 = (int *)*param_3;
    uVar3 = *(ushort *)(piVar10 + 2);
  }
  else {
    puVar8 = (____const_u8)0x0;
    uVar3 = *(ushort *)(piVar10 + 2);
  }
  if (((uVar3 >> 1 & 1) == 0) || (*(char *)((long)piVar10 + 10) != '\x01')) {
    if ((uVar3 >> 4 & 1) == 0) {
      if ((uVar3 & 1) == 0) {
        iVar6 = valueBytes(piVar10,1);
      }
      else {
        iVar6 = 0;
      }
    }
    else {
      iVar6 = piVar10[3];
      if ((uVar3 >> 0xe & 1) != 0) {
        iVar6 = *piVar10 + iVar6;
      }
    }
  }
  else {
    iVar6 = piVar10[3];
  }
  if (puVar8 != (____const_u8)0x0) {
    uVar1 = *(uint *)(lVar7 + 0x18);
    uVar9 = uVar1 + iVar6;
    if (*(uint *)(lVar7 + 0x10) <= uVar9) {
      enlargeAndAppend(lVar7);
      return;
    }
    if (iVar6 != 0) {
      *(uint *)(lVar7 + 0x18) = uVar9;
      memcpyFast((____u8)(*(long *)(lVar7 + 8) + (ulong)uVar1),puVar8,(long)iVar6);
      return;
    }
  }
  return;
}

