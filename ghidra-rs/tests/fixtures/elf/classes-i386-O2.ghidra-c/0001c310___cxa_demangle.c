
char * __cxa_demangle(char *MangledName,char *Buf,size_t *N,intptr_t *Status)

{
  DefaultAllocator *pDVar1;
  bool bVar2;
  char *pcVar3;
  BlockMeta *pBVar4;
  size_t sVar5;
  Node *pNVar6;
  BlockMeta *pBVar7;
  int iVar8;
  intptr_t iVar9;
  size_t sVar10;
  uint uVar11;
  char *pcVar12;
  char *pcVar13;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *this;
  undefined1 in_stack_ffffee18;
  char *args;
  Node **args_1;
  Demangler Parser;
  OutputBuffer O;
  
                    /* Unresolved local var: intptr_t InternalStatus@[???]
                       Unresolved local var: Node * AST@[???] */
  if ((MangledName == (char *)0x0) || (N == (size_t *)0x0 && Buf != (char *)0x0)) {
    if (Status == (intptr_t *)0x0) {
      return (char *)0x0;
    }
    *Status = -3;
    return (char *)0x0;
  }
  this = (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *)MangledName;
  sVar5 = strlen(MangledName);
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Last = MangledName + sVar5;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .First = MangledName;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.First = Parser.
                 super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 .Names.Inline;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Cap = (Node **)&Parser.
                         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                         .Subs;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[1] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[2] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[3] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[4] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[5] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[6] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[7] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[8] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[9] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[10] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0xb] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0xc] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0xd] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0xe] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0xf] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x10] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x11] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x12] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x13] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x14] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x15] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x16] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x17] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x18] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x19] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1a] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1b] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1c] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1d] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1e] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Inline[0x1f] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.First = Parser.
                super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                .Subs.Inline;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Cap = (Node **)&Parser.
                        super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                        .OuterTemplateParams;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[1] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[2] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[3] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[4] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[5] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[6] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[7] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[8] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[9] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[10] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0xb] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0xc] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0xd] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0xe] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0xf] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x10] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x11] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x12] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x13] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x14] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x15] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x16] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x17] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x18] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x19] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1a] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1b] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1c] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1d] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1e] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Inline[0x1f] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.First =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .OuterTemplateParams.Inline;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Cap =
       (Node **)&Parser.
                 super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 .TemplateParams;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[0] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[1] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[2] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[3] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[4] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[5] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[6] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Inline[7] = (Node *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.First =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .TemplateParams.Inline;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Cap =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
       &Parser.
        super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        .ForwardTemplateRefs;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Inline[0] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Inline[1] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Inline[2] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Inline[3] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.First =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .ForwardTemplateRefs.Inline;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Cap =
       (ForwardTemplateReference **)
       &Parser.
        super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        .TryToParseTemplateArgs;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Inline[2] = (ForwardTemplateReference *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Inline[3] = (ForwardTemplateReference *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Inline[0] = (ForwardTemplateReference *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Inline[1] = (ForwardTemplateReference *)0x0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TryToParseTemplateArgs = true;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .PermitForwardTemplateReferences = false;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .HasIncompleteTemplateParameterTracking = false;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ParsingLambdaParamsAtLevel = 0xffffffff;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .NumSyntheticTemplateParameters[2] = 0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[0] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[1] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[2] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[3] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .NumSyntheticTemplateParameters[0] = 0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .NumSyntheticTemplateParameters[1] = 0;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[4] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[5] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[6] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[7] = '\0';
  pDVar1 = &Parser.
            super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            .ASTAllocator;
                    /* Unresolved local var: Node * Ty@[???] */
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Names.Last = Parser.
                super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                .Names.First;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .Subs.Last = Parser.
               super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               .Subs.First;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .OuterTemplateParams.Last =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .OuterTemplateParams.First;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .TemplateParams.Last =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .TemplateParams.First;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ForwardTemplateRefs.Last =
       Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .ForwardTemplateRefs.First;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.BlockList = (BlockMeta *)pDVar1;
  if (sVar5 < 2) {
LAB_0001c5d8:
                    /* try { // try from 0001c5d8 to 0001c70b has its CatchHandler @ 0001c9ac */
    pNVar6 = anon_unknown.dwarf_332d::itanium_demangle::
             AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             ::parseType(this);
    if (Parser.
        super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        .Last == Parser.
                 super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 .First) {
LAB_0001c7ee:
      if (pNVar6 != (Node *)0x0) goto LAB_0001c7f6;
    }
    iVar9 = -2;
    pcVar12 = (char *)0x0;
  }
  else {
                    /* Unresolved local var: size_type __rlen@[???] */
    if (*(short *)MangledName != 0x5a5f) {
      if (sVar5 == 2) goto LAB_0001c5d8;
                    /* Unresolved local var: size_type __rlen@[???] */
      if (MangledName[2] == 'Z' && *(short *)MangledName == 0x5f5f) {
        iVar8 = 3;
        goto LAB_0001c60d;
      }
      if (sVar5 < 4) goto LAB_0001c5d8;
                    /* Unresolved local var: size_type __rlen@[???] */
      if (*(int *)MangledName == 0x5a5f5f5f) {
        iVar8 = 4;
      }
      else {
                    /* Unresolved local var: size_type __rlen@[???] */
        if ((sVar5 == 4) || (MangledName[4] != 'Z' || *(int *)MangledName != 0x5f5f5f5f))
        goto LAB_0001c5d8;
        iVar8 = 5;
      }
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .First = MangledName + iVar8;
                    /* Unresolved local var: Node * Encoding@[???]
                       Unresolved local var: bool RequireNumber@[???] */
      O._vptr_OutputBuffer =
           (_func_int **)
           anon_unknown.dwarf_332d::itanium_demangle::
           AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           ::parseEncoding(this,(bool)in_stack_ffffee18);
      pcVar3 = Parser.
               super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               .Last;
      pcVar12 = Parser.
                super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                .First;
      pNVar6 = (Node *)0x0;
      if (((Node *)O._vptr_OutputBuffer != (Node *)0x0) &&
         (0xc < (uint)((int)Parser.
                            super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            .Last -
                      (int)Parser.
                           super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                           .First))) {
                    /* Unresolved local var: size_type __rlen@[???]
                       Unresolved local var: intptr_t __retval@[???] */
        args = "_block_invoke";
        args_1 = (Node **)0xd;
        iVar8 = bcmp(Parser.
                     super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     .First,"_block_invoke",0xd);
        pNVar6 = (Node *)0x0;
        if (iVar8 == 0) {
          Parser.
          super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          .First = pcVar12 + 0xd;
          if ((Parser.
               super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               .First == pcVar3) ||
             (*Parser.
               super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               .First != '_')) {
            bVar2 = false;
          }
          else {
            Parser.
            super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
            .First = pcVar12 + 0xe;
            bVar2 = true;
          }
          pcVar12 = Parser.
                    super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    .First;
                    /* Unresolved local var: char * Tmp@[DW_OP_reg0(EAX)] */
          if ((pcVar3 != Parser.
                         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                         .First) &&
             ((int)*Parser.
                    super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                    .First - 0x30U < 10)) {
            do {
              if (9 < (int)*Parser.
                            super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            .First - 0x30U) {
                pcVar13 = Parser.
                          super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                          .First;
                goto LAB_0001c7b5;
              }
              Parser.
              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              .First = Parser.
                       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                       .First + 1;
            } while (Parser.
                     super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     .First != pcVar3);
            pcVar13 = pcVar3;
LAB_0001c7b5:
            bVar2 = (bool)(bVar2 & pcVar13 == pcVar12);
          }
          if (bVar2) {
LAB_0001c7ec:
            pNVar6 = (Node *)0x0;
          }
          else {
            if (pcVar3 != Parser.
                          super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                          .First) {
              if (*Parser.
                   super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   .First != '.') goto LAB_0001c7ec;
              Parser.
              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              .First = pcVar3;
            }
            pNVar6 = anon_unknown.dwarf_332d::itanium_demangle::
                     AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     ::
                     make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                               ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                 *)&O,(char (*) [34])args,args_1);
          }
        }
      }
      goto LAB_0001c7ee;
    }
    iVar8 = 2;
LAB_0001c60d:
    Parser.
    super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
    .First = MangledName + iVar8;
                    /* Unresolved local var: Node * Encoding@[???] */
    pNVar6 = anon_unknown.dwarf_332d::itanium_demangle::
             AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             ::parseEncoding(this,(bool)in_stack_ffffee18);
    pBVar4 = Parser.
             super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             .ASTAllocator.Alloc.BlockList;
    pcVar3 = Parser.
             super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             .First;
    iVar9 = -2;
    pcVar12 = (char *)0x0;
    if (pNVar6 == (Node *)0x0) goto LAB_0001c8c6;
    iVar8 = (int)Parser.
                 super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 .Last -
            (int)Parser.
                 super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 .First;
    if (iVar8 != 0) {
      if (*Parser.
           super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           .First != '.') goto LAB_0001c8c6;
      sVar10 = (Parser.
                super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                .ASTAllocator.Alloc.BlockList)->Current;
      if (sVar10 - 0xfd8 < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar7 = malloc(0x1000);
        if (pBVar7 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        pBVar7->Next = pBVar4;
        pBVar7->Current = 0;
        sVar10 = 0;
        Parser.
        super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
        .ASTAllocator.Alloc.BlockList = pBVar7;
      }
      (Parser.
       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
       .ASTAllocator.Alloc.BlockList)->Current = sVar10 + 0x20;
      *(undefined1 *)
       ((int)&Parser.
              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              .ASTAllocator.Alloc.BlockList[1].Current + sVar10) = 1;
      *(ushort *)
       ((int)&Parser.
              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              .ASTAllocator.Alloc.BlockList[1].Current + sVar10 + 1) =
           *(ushort *)
            ((int)&Parser.
                   super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   .ASTAllocator.Alloc.BlockList[1].Current + sVar10 + 1) & 0xf000 | 0x540;
      *(undefined ***)
       ((int)&Parser.
              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              .ASTAllocator.Alloc.BlockList[1].Next + sVar10) = &PTR_hasRHSComponentSlow_0003da1c;
      *(Node **)((int)&Parser.
                       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                       .ASTAllocator.Alloc.BlockList[2].Next + sVar10) = pNVar6;
      *(char **)((int)&Parser.
                       super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                       .ASTAllocator.Alloc.BlockList[2].Current + sVar10) = pcVar3;
      *(int *)((int)&Parser.
                     super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                     .ASTAllocator.Alloc.BlockList[3].Next + sVar10) = iVar8;
      pNVar6 = (Node *)((int)&Parser.
                              super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              .ASTAllocator.Alloc.BlockList[1].Next + sVar10);
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .First = Parser.
               super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               .Last;
    }
LAB_0001c7f6:
    if (Buf == (char *)0x0) {
      O.BufferCapacity = 0;
    }
    else {
      O.BufferCapacity = *N;
    }
    O._vptr_OutputBuffer = (_func_int **)&PTR__OutputBuffer_0003c78c;
    O.Buffer = Buf;
    O.CurrentPosition = 0;
    O.CurrentPackIndex = 0xffffffff;
    O.CurrentPackMax = 0xffffffff;
    O.TemplateTracker.ParenDepth = 0;
    O.TemplateTracker.InsideTemplate = false;
                    /* try { // try from 0001c83c to 0001c86b has its CatchHandler @ 0001c9aa */
    (*pNVar6->_vptr_Node[8])(pNVar6,&O);
    if (pNVar6->RHSComponentCache != 1) {
      (*O._vptr_OutputBuffer[3])(&O,pNVar6);
    }
                    /* Unresolved local var: size_t Need@[???] */
    uVar11 = O.CurrentPosition + 1;
    if (O.BufferCapacity < uVar11) {
      O.BufferCapacity = O.BufferCapacity * 2;
      if (O.BufferCapacity <= O.CurrentPosition + 0x3e1) {
        O.BufferCapacity = O.CurrentPosition + 0x3e1;
      }
      O.Buffer = realloc(O.Buffer,O.BufferCapacity);
      if (O.Buffer == (char *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      uVar11 = O.CurrentPosition + 1;
    }
    O.Buffer[O.CurrentPosition] = '\0';
    if (N != (size_t *)0x0) {
      *N = uVar11;
    }
    iVar9 = 0;
    pcVar12 = O.Buffer;
    O.CurrentPosition = uVar11;
  }
LAB_0001c8c6:
  if (Status != (intptr_t *)0x0) {
    *Status = iVar9;
  }
  while (pBVar4 = Parser.
                  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  .ASTAllocator.Alloc.BlockList, pBVar4 != (BlockMeta *)0x0) {
                    /* Unresolved local var: BlockMeta * Tmp@[DW_OP_reg0(EAX)] */
    Parser.
    super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
    .ASTAllocator.Alloc.BlockList = pBVar4->Next;
    if (pBVar4 != (BlockMeta *)pDVar1) {
      free(pBVar4);
    }
  }
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  ._404_8_ = Parser.
             super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             ._404_8_ & 0xffffffff;
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[4] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[5] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[6] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.InitialBuffer[7] = '\0';
  Parser.
  super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  .ASTAllocator.Alloc.BlockList = (BlockMeta *)pDVar1;
  if (Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .ForwardTemplateRefs.First !=
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .ForwardTemplateRefs.Inline) {
    free(Parser.
         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         .ForwardTemplateRefs.First);
  }
  if (Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .TemplateParams.First !=
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .TemplateParams.Inline) {
    free(Parser.
         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         .TemplateParams.First);
  }
  if (Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .OuterTemplateParams.First !=
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .OuterTemplateParams.Inline) {
    free(Parser.
         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         .OuterTemplateParams.First);
  }
  if (Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .Subs.First !=
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .Subs.Inline) {
    free(Parser.
         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         .Subs.First);
  }
  if (Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .Names.First !=
      Parser.
      super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
      .Names.Inline) {
    free(Parser.
         super_AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
         .Names.First);
  }
  return pcVar12;
}

