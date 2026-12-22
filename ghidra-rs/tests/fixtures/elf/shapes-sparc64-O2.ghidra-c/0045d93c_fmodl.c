
/* WARNING: Removing unreachable block (ram,0x0045da48) */
/* WARNING: Removing unreachable block (ram,0x0045dba8) */
/* WARNING: Removing unreachable block (ram,0x0045db20) */
/* WARNING: Removing unreachable block (ram,0x0045dec8) */
/* WARNING: Removing unreachable block (ram,0x0045de8c) */
/* WARNING: Removing unreachable block (ram,0x0045da14) */
/* WARNING: Removing unreachable block (ram,0x0045d93c) */
/* WARNING: Removing unreachable block (ram,0x0045d9ec) */
/* WARNING: Removing unreachable block (ram,0x0045dda4) */
/* WARNING: Removing unreachable block (ram,0x0045dc34) */
/* WARNING: Removing unreachable block (ram,0x0045dbe8) */
/* WARNING: Removing unreachable block (ram,0x0045dab4) */
/* WARNING: Removing unreachable block (ram,0x0045d9b0) */
/* WARNING: Removing unreachable block (ram,0x0045d940) */

undefined **
fmodl(double param_1,ulonglong param_2,double param_3,ulonglong param_4,undefined8 param_5,
     undefined8 param_6,undefined8 param_7,undefined8 param_8,undefined8 param_9,undefined8 param_10
     ,undefined8 param_11,undefined8 param_12)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  double *pdVar4;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  double dVar10;
  double dVar11;
  double local_res57f;
  ulonglong local_res587;
  double local_res58f;
  ulonglong local_res597;
  undefined8 local_res59f;
  undefined8 local_res5a7;
  undefined8 local_res5af;
  undefined8 local_res5b7;
  undefined8 local_res5bf;
  undefined8 local_res5c7;
  undefined1 local_res5cf [16];
  undefined8 local_res5df;
  undefined8 local_res5e7;
  double local_res5ef;
  ulonglong local_res5f7;
  undefined1 local_res5ff [16];
  undefined8 local_res60f;
  undefined8 local_res617;
  double local_res61f;
  ulonglong local_res627;
  undefined1 local_res62f [16];
  undefined8 local_res63f;
  undefined8 local_res647;
  ulonglong local_res64f;
  ulonglong local_res657;
  undefined1 local_res65f [16];
  ulonglong local_res66f [2];
  undefined1 local_res67f [16];
  double local_res68f [2];
  undefined8 local_res69f;
  undefined8 local_res6a7;
  double local_res6af;
  ulonglong local_res6b7;
  double local_res6bf;
  ulonglong local_res6c7;
  double local_res6cf [2];
  double local_res6df [2];
  undefined8 local_res6ef;
  undefined8 local_res6f7;
  double local_res6ff;
  ulonglong local_res707;
  double local_res70f;
  ulonglong local_res717;
  double local_res71f;
  undefined8 local_res72f;
  undefined8 local_res737;
  double local_res73f;
  ulonglong local_res747;
  undefined1 local_res74f [16];
  double local_res75f;
  ulonglong local_res767;
  double local_res76f;
  ulonglong local_res777;
  double local_res77f;
  ulonglong local_res787;
  double local_res78f;
  ulonglong local_res797;
  double local_res79f;
  ulonglong local_res7a7;
  double local_res7af;
  ulonglong local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  double local_res7cf;
  ulonglong local_res7d7;
  
  local_res7bf = 0;
  local_res7c7 = 0;
  pdVar4 = &local_res7cf;
  local_res7cf = param_3;
  local_res7d7 = param_4;
  _Qp_feq(pdVar4,&local_res7bf,param_9,param_10,param_11,param_12);
  if ((int)pdVar4 == 0) {
    pdVar4 = &local_res7af;
    local_res79f = param_3;
    local_res7a7 = param_4;
    local_res7af = param_3;
    local_res7b7 = param_4;
    _Qp_cmp(pdVar4,&local_res79f);
    if ((int)pdVar4 != 3) {
      uVar6 = (ulonglong)param_1 >> 0x30 & 0x7fff;
      if ((int)uVar6 != 0x7fff) {
        dVar10 = ABS(param_1);
        dVar11 = ABS(param_3);
        pdVar4 = &local_res78f;
        local_res77f = dVar11;
        local_res787 = param_4;
        local_res78f = dVar10;
        local_res797 = param_2;
        _Qp_cmp(pdVar4,&local_res77f);
        if ((int)pdVar4 < 2) {
          pdVar4 = &local_res76f;
          local_res75f = dVar11;
          local_res767 = param_4;
          local_res76f = dVar10;
          local_res777 = param_2;
          _Qp_feq(param_3,pdVar4,&local_res75f);
          if ((int)pdVar4 == 0) {
            return &_GLOBAL_OFFSET_TABLE_;
          }
          local_res72f = 0;
          local_res737 = 0;
          local_res73f = param_1;
          local_res747 = param_2;
          _Qp_mul(0,param_6,local_res74f,&local_res73f,&local_res72f);
          return &_GLOBAL_OFFSET_TABLE_;
        }
        uVar8 = (ulonglong)param_3 >> 0x30 & 0x7fff;
        local_res68f[0] = dVar10;
        uVar7 = param_2;
        if ((int)uVar6 == 0) {
          local_res6ef = 0x4077000000000000;
          local_res6f7 = 0;
          local_res6ff = dVar10;
          local_res707 = param_2;
          _Qp_mul(&local_res70f,&local_res6ff,&local_res6ef);
          local_res71f = local_res70f;
          uVar6 = ((ulonglong)local_res70f >> 0x30) - 0x78;
          local_res68f[0] = local_res70f;
          uVar7 = local_res717;
        }
        if ((int)uVar8 == 0) {
          local_res69f = 0x4077000000000000;
          local_res6a7 = 0;
          local_res6af = dVar11;
          local_res6b7 = param_4;
          _Qp_mul(&local_res6bf,&local_res6af,&local_res69f);
          local_res6cf[0] = local_res6bf;
          *(ulonglong *)((ulonglong)local_res6cf | 8) = local_res6c7;
          uVar1 = *(ulonglong *)((ulonglong)local_res6cf | 8);
          uVar8 = ((ulonglong)local_res6bf >> 0x30) - 0x78;
        }
        else {
          *(ulonglong *)((ulonglong)local_res6df | 8) = param_4;
          uVar1 = *(ulonglong *)((ulonglong)local_res6df | 8);
          local_res6bf = dVar11;
          local_res6df[0] = dVar11;
        }
        *(ulonglong *)((ulonglong)local_res68f | 8) = uVar7;
        uVar7 = *(ulonglong *)((ulonglong)local_res68f | 8);
        uVar2 = (ulonglong)local_res68f[0] & 0xffffffffffff | 0x1000000000000;
        iVar9 = (int)uVar8;
        uVar3 = (ulonglong)local_res6bf & 0xffffffffffff | 0x1000000000000;
        if (iVar9 < (int)uVar6) {
          do {
            while (lVar5 = (uVar2 - uVar3) - (ulonglong)(uVar7 < uVar1), -1 < lVar5) {
              uVar7 = uVar7 - uVar1;
              if (lVar5 == 0 && uVar7 == 0) {
                local_res5df = 0;
                local_res5e7 = 0;
                local_res5ef = param_1;
                local_res5f7 = param_2;
                _Qp_mul(0,param_6,local_res5ff,&local_res5ef,&local_res5df);
                return &_GLOBAL_OFFSET_TABLE_;
              }
              uVar2 = lVar5 * 2 | uVar7 >> 0x3f;
              uVar6 = uVar6 - 1;
              uVar7 = uVar7 * 2;
              if ((int)uVar6 <= iVar9) goto LAB_0045dd48;
            }
            uVar2 = uVar2 << 1 | uVar7 >> 0x3f;
            uVar6 = uVar6 - 1;
            uVar7 = uVar7 << 1;
          } while (iVar9 < (int)uVar6);
LAB_0045dd48:
          uVar6 = uVar8;
        }
        uVar8 = (uVar2 - uVar3) - (ulonglong)(uVar7 < uVar1);
        if ((-1 < (longlong)uVar8) &&
           (uVar7 = uVar7 - uVar1, uVar2 = uVar8, uVar8 == 0 && uVar7 == 0)) {
          local_res60f = 0;
          local_res617 = 0;
          local_res61f = param_1;
          local_res627 = param_2;
          _Qp_mul(0,param_6,local_res62f,&local_res61f,&local_res60f);
          return &_GLOBAL_OFFSET_TABLE_;
        }
        for (; uVar2 < 0x1000000000000; uVar2 = uVar2 << 1 | uVar8) {
          uVar8 = uVar7 >> 0x3f;
          uVar7 = uVar7 << 1;
          uVar6 = uVar6 - 1;
        }
        uVar8 = (ulonglong)param_1 >> 0x30 & 0x8000;
        if ((int)uVar6 < 1) {
          *(ulonglong *)((ulonglong)local_res66f | 8) = uVar7;
          local_res64f = uVar2 & 0xffffffffffff | (uVar6 + 0x78 | uVar8) << 0x30;
          local_res657 = *(ulonglong *)((ulonglong)local_res66f | 8);
          local_res63f = 0x3f87000000000000;
          local_res647 = 0;
          local_res66f[0] = local_res64f;
          _Qp_mul(local_res65f,&local_res64f,&local_res63f);
          return (undefined **)&_LCPI173_2;
        }
        *(ulonglong *)((ulonglong)local_res67f | 8) = uVar7;
        return (undefined **)(uVar2 & 0xffffffffffff | (uVar8 | uVar6) << 0x30);
      }
    }
  }
  local_res57f = param_3;
  local_res587 = param_4;
  local_res58f = param_1;
  local_res597 = param_2;
  _Qp_mul(&local_res59f,&local_res58f,&local_res57f);
  local_res5c7 = local_res5a7;
  local_res5bf = local_res59f;
  local_res5af = local_res59f;
  local_res5b7 = local_res5a7;
  _Qp_div(local_res5cf,&local_res5bf,&local_res5af);
  return &_GLOBAL_OFFSET_TABLE_;
}

