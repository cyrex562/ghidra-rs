
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::SaveTemplateParams::SaveTemplateParams((anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>*) */

SaveTemplateParams * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams(SaveTemplateParams *this,AbstractManglingParser *param_1)

{
  AbstractManglingParser *pAVar1;
  AbstractManglingParser *pAVar2;
  AbstractManglingParser *pAVar3;
  undefined8 uVar4;
  long lVar5;
  SaveTemplateParams *pSVar6;
  SaveTemplateParams *pSVar7;
  SaveTemplateParams *pSVar8;
  
  pSVar7 = this + 0x20;
  *(undefined8 *)(this + 0x28) = 0;
  *(undefined8 *)pSVar7 = 0;
  *(AbstractManglingParser **)this = param_1;
  *(SaveTemplateParams **)(this + 8) = pSVar7;
  pSVar6 = this + 0x58;
  *(undefined8 *)(this + 0x60) = 0;
  *(undefined8 *)pSVar6 = 0;
  pSVar8 = this + 0x40;
  *(SaveTemplateParams **)pSVar8 = pSVar6;
  *(SaveTemplateParams **)(this + 0x10) = pSVar7;
  *(SaveTemplateParams **)(this + 0x18) = pSVar8;
  *(undefined8 *)(this + 0x38) = 0;
  *(undefined8 *)(this + 0x30) = 0;
  *(SaveTemplateParams **)(this + 0x48) = pSVar6;
  *(SaveTemplateParams **)(this + 0x50) = this + 0x98;
  *(undefined8 *)(this + 0x70) = 0;
  *(undefined8 *)(this + 0x68) = 0;
  *(undefined8 *)(this + 0x80) = 0;
  *(undefined8 *)(this + 0x78) = 0;
  *(undefined8 *)(this + 0x90) = 0;
  *(undefined8 *)(this + 0x88) = 0;
  pAVar1 = *(AbstractManglingParser **)(param_1 + 0x298);
  pAVar3 = param_1 + 0x2b0;
  if (pAVar1 == pAVar3) {
    _memmove(pSVar7,pAVar1,*(long *)(param_1 + 0x2a0) - (long)pAVar1);
    pAVar3 = *(AbstractManglingParser **)(param_1 + 0x298);
    *(SaveTemplateParams **)(this + 0x10) = pSVar7 + (*(long *)(param_1 + 0x2a0) - (long)pAVar3);
    *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar3;
    pSVar7 = *(SaveTemplateParams **)(this + 0x40);
  }
  else {
    *(AbstractManglingParser **)(this + 8) = pAVar1;
    uVar4 = *(undefined8 *)(param_1 + 0x2a0);
    *(undefined8 *)(this + 0x18) = *(undefined8 *)(param_1 + 0x2a8);
    *(undefined8 *)(this + 0x10) = uVar4;
    *(AbstractManglingParser **)(param_1 + 0x298) = pAVar3;
    *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar3;
    *(AbstractManglingParser **)(param_1 + 0x2a8) = param_1 + 0x2d0;
    pSVar7 = pSVar6;
  }
  pAVar2 = *(AbstractManglingParser **)(param_1 + 0x240);
  pAVar1 = param_1 + 600;
  if (pAVar2 == pAVar1) {
    if (pSVar7 != pSVar6) {
      _free(pSVar7);
      *(SaveTemplateParams **)(this + 0x40) = pSVar6;
      *(SaveTemplateParams **)(this + 0x48) = pSVar6;
      *(SaveTemplateParams **)(this + 0x50) = this + 0x98;
      pAVar2 = *(AbstractManglingParser **)(param_1 + 0x240);
      pSVar7 = pSVar6;
    }
    _memmove(pSVar7,pAVar2,*(long *)(param_1 + 0x248) - (long)pAVar2);
    lVar5 = *(long *)(param_1 + 0x240);
    *(long *)(this + 0x48) = *(long *)(this + 0x40) + (*(long *)(param_1 + 0x248) - lVar5);
    *(long *)(param_1 + 0x248) = lVar5;
    param_1 = *(AbstractManglingParser **)this;
    pAVar3 = *(AbstractManglingParser **)(param_1 + 0x298);
    pAVar1 = *(AbstractManglingParser **)(param_1 + 0x240);
  }
  else {
    *(AbstractManglingParser **)pSVar8 = pAVar2;
    if (pSVar7 == pSVar6) {
      uVar4 = *(undefined8 *)(param_1 + 0x248);
      *(undefined8 *)(this + 0x50) = *(undefined8 *)(param_1 + 0x250);
      *(undefined8 *)(this + 0x48) = uVar4;
      *(AbstractManglingParser **)(param_1 + 0x240) = pAVar1;
      *(AbstractManglingParser **)(param_1 + 0x248) = pAVar1;
      *(AbstractManglingParser **)(param_1 + 0x250) = param_1 + 0x298;
    }
    else {
      *(SaveTemplateParams **)(param_1 + 0x240) = pSVar7;
      uVar4 = *(undefined8 *)(this + 0x48);
      *(undefined8 *)(this + 0x48) = *(undefined8 *)(param_1 + 0x248);
      *(undefined8 *)(param_1 + 0x248) = uVar4;
      uVar4 = *(undefined8 *)(this + 0x50);
      *(undefined8 *)(this + 0x50) = *(undefined8 *)(param_1 + 0x250);
      *(undefined8 *)(param_1 + 0x250) = uVar4;
      pAVar1 = *(AbstractManglingParser **)(param_1 + 0x240);
      *(AbstractManglingParser **)(param_1 + 0x248) = pAVar1;
    }
  }
  *(AbstractManglingParser **)(param_1 + 0x2a0) = pAVar3;
  *(AbstractManglingParser **)(param_1 + 0x248) = pAVar1;
  return this;
}

