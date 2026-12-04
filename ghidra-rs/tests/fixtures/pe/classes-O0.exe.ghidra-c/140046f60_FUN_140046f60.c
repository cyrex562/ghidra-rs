
void FUN_140046f60(longlong param_1,longlong param_2)

{
  char *pcVar1;
  int iVar2;
  ulonglong uVar3;
  void *pvVar4;
  longlong lVar5;
  ulonglong _NewSize;
  ulonglong uVar6;
  char cVar7;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar11;
  char cVar12;
  char cVar13;
  char cVar14;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  undefined8 uStack_40;
  
  if (0xf < *(ulonglong *)(param_1 + 0x18)) {
    pcVar1 = *(char **)(param_1 + 0x10);
    cVar7 = -0x57;
    if ((int)pcVar1[9] - 0x30U < 10) {
      cVar7 = -0x30;
    }
    cVar9 = -0x57;
    if ((int)pcVar1[0xb] - 0x30U < 10) {
      cVar9 = -0x30;
    }
    cVar10 = -0x57;
    if ((int)pcVar1[7] - 0x30U < 10) {
      cVar10 = -0x30;
    }
    cVar11 = -0x57;
    if ((int)pcVar1[3] - 0x30U < 10) {
      cVar11 = -0x30;
    }
    cVar12 = -0x57;
    if ((int)pcVar1[1] - 0x30U < 10) {
      cVar12 = -0x30;
    }
    cVar13 = -0x57;
    if ((int)pcVar1[5] - 0x30U < 10) {
      cVar13 = -0x30;
    }
    cVar14 = -0x57;
    if ((int)pcVar1[0xd] - 0x30U < 10) {
      cVar14 = -0x30;
    }
    cVar8 = -0x57;
    if ((int)pcVar1[0xf] - 0x30U < 10) {
      cVar8 = -0x30;
    }
    local_48 = 0;
    uStack_40 = 0;
    local_58 = 0;
    uStack_50 = 0;
    iVar2 = FUN_1400392d0(&local_58,0x20,&DAT_140065248,
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[6] - 0x30U) * '\t' + pcVar1[6]) * '\x10' +
                                cVar10 + pcVar1[7]) << 0x20 |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[8] - 0x30U) * '\t' + pcVar1[8]) * '\x10' +
                                cVar7 + pcVar1[9]) << 0x18 |
                          (ulonglong)
                          (byte)(((9 < (int)*pcVar1 - 0x30U) * '\t' + *pcVar1) * '\x10' +
                                cVar12 + pcVar1[1]) << 0x38 |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[0xe] - 0x30U) * '\t' + pcVar1[0xe]) * '\x10' +
                                cVar8 + pcVar1[0xf]) |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[2] - 0x30U) * '\t' + pcVar1[2]) * '\x10' +
                                cVar11 + pcVar1[3]) << 0x30 |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[0xc] - 0x30U) * '\t' + pcVar1[0xc]) * '\x10' +
                                cVar14 + pcVar1[0xd]) << 8 |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[4] - 0x30U) * '\t' + pcVar1[4]) * '\x10' +
                                cVar13 + pcVar1[5]) << 0x28 |
                          (ulonglong)
                          (byte)(((9 < (int)pcVar1[10] - 0x30U) * '\t' + pcVar1[10]) * '\x10' +
                                cVar9 + pcVar1[0xb]) << 0x10);
    if (iVar2 != 0) {
      uVar6 = (ulonglong)iVar2;
      lVar5 = *(longlong *)(param_2 + 0x10);
      if (*(ulonglong *)(param_2 + 0x18) < lVar5 + uVar6) {
        uVar3 = lVar5 + uVar6 + 0x3e0;
        _NewSize = *(ulonglong *)(param_2 + 0x18) * 2;
        if (_NewSize <= uVar3) {
          _NewSize = uVar3;
        }
        *(ulonglong *)(param_2 + 0x18) = _NewSize;
        pvVar4 = realloc(*(void **)(param_2 + 8),_NewSize);
        *(void **)(param_2 + 8) = pvVar4;
        if (pvVar4 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
          abort();
        }
        lVar5 = *(longlong *)(param_2 + 0x10);
      }
      else {
        pvVar4 = *(void **)(param_2 + 8);
      }
      FUN_140012c40((undefined8 *)(lVar5 + (longlong)pvVar4),&local_58,uVar6);
      *(longlong *)(param_2 + 0x10) = *(longlong *)(param_2 + 0x10) + uVar6;
    }
  }
  return;
}

