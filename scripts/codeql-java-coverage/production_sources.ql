// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import java

from File source
where
  source.isSourceFile() and
  exists(Element declaration | declaration.fromSource() and declaration.getFile() = source)
select source.getRelativePath() as path
