with open('src/gitshield/db/models.py', 'r') as f:
    lines = f.readlines()

# Find the line with 'class Repository(Base):'
repo_line = None
for i, line in enumerate(lines):
    if line.strip() == 'class Repository(Base):':
        repo_line = i
        break

if repo_line is not None:
    # Insert the MonitoredUser class before the Repository class
    monitored_user_class = [
        '\n',
        '\n',
        'class MonitoredUser(Base):\n',
        '    """Approved company users whose public GitHub accounts are monitored."""\n',
        '    __tablename__ = "monitored_users"\n',
        '\n',
        '    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)\n',
        '    company_user_id: Mapped[str] = mapped_column(\n',
        '        String(100), unique=True, index=True, nullable=False)\n',
        '    github_username: Mapped[str] = mapped_column(\n',
        '        String(200), unique=True, index=True, nullable=False)\n',
        '    email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)\n',
        '    department: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)\n',
        '    status: Mapped[str] = mapped_column(String(50), default="active", nullable=False)\n',
        '    approved_by: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)\n',
        '    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)\n',
        '    created_at: Mapped[datetime] = mapped_column(\n',
        '        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))\n',
        '    updated_at: Mapped[datetime] = mapped_column(\n',
        '        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))\n',
        '\n',
        '    findings: Mapped[List["Finding"]] = relationship(\n',
        '        "Finding", back_populates="monitored_user", cascade="all, delete-orphan")\n',
        '    dark_web_correlations: Mapped[List["DarkWebCorrelation"]] = relationship(\n',
        '        "DarkWebCorrelation", back_populates="monitored_user", cascade="all, delete-orphan")\n',
        '\n',
        '\n',
    ]

    # Insert the new class before Repository class
    lines[repo_line:repo_line] = monitored_user_class

    # Write back
    with open('src/gitshield/db/models.py', 'w') as f:
        f.writelines(lines)
    
    print('MonitoredUser class added successfully')
